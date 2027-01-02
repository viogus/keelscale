//! DERP relay fan-out: one underlay-transport task per DERP region from the control derp map.
//!
//! [`Multiderp`] spawns a connection task per region, keeps the home region always-on, and lets the
//! others idle out after a grace period. It also demuxes disco frames (e.g. `CallMeMaybe`) relayed
//! over DERP into the magicsock so a relay-only peer can still open a direct path, and sends back
//! the pong the magicsock seals for a disco ping relayed over DERP.
//!
//! Anti-leak: STUN server collection ([`stun_servers_from_regions`]) emits only `FixedAddr` v4
//! servers — never `UseDns` — so probing never triggers a second DNS-resolution egress path.

use core::net::{SocketAddr, SocketAddrV4, SocketAddrV6};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex as StdMutex, RwLock},
    time::{Duration, Instant},
};

use rand::RngExt;
use tokio::{
    sync::{mpsc, watch},
    task::JoinSet,
};
use ts_control::DerpRegion;
use ts_derp::RegionId;
use ts_keys::{NodeKeyPair, NodePublicKey};
use ts_magicsock::{DerpSource, MagicSock, RelayedDisco};
use ts_transport::{
    BatchRecvIter, PeerId, UnderlayTransport, UnderlayTransportExt, UnderlayTransportId,
};

use crate::{
    Env, Error,
    actor::{Actor, ActorRef, Context, DelegatedReply, Message, SendError},
    dataplane::{
        DataplaneActor, NewAuthenticatedUnderlayTransport, UnderlayFromDataplane,
        UnderlayToDataplane,
    },
    derp_latency::DerpLatencyMeasurement,
    peer_tracker::{PeerDb, PeerState},
};

type StunDnsCacheMap = HashMap<(String, u16), (Instant, bool, Vec<SocketAddr>)>;

/// Reconnect backoff for a DERP region task, mirroring Go's `util/backoff` (the schedule magicsock
/// uses for its DERP readers): the delay grows as `n²·10ms`, is capped at [`DERP_BACKOFF_MAX`], and
/// is jittered to a uniform `[0.5×, 1.5×)` to avoid a thundering herd of clients reconnecting in
/// lock-step. `n` increments on each consecutive failure and resets to 0 on a clean run, so a flaky
/// or restarting region is retried with increasing spacing instead of the old flat 2 Hz storm.
#[derive(Debug, Default)]
struct DerpBackoff {
    n: u32,
}

/// Cap on the DERP reconnect backoff delay for the home region (Go magicsock passes
/// `5*time.Second` to `NewBackoff`).
const DERP_BACKOFF_MAX: Duration = Duration::from_secs(5);
/// Cap on the DERP reconnect backoff delay for non-home regions.
const DERP_NON_HOME_BACKOFF_MAX: Duration = Duration::from_secs(30);

impl DerpBackoff {
    /// Reset the backoff after a successful (non-error) region run, so the next failure starts from
    /// the bottom of the schedule again.
    fn reset(&mut self) {
        self.n = 0;
    }

    /// The next backoff delay, advancing the counter. `n²·10ms` capped at `DERP_BACKOFF_MAX`, then
    /// scaled by a random factor in `[0.5, 1.5)` (matching Go's `rand.Float64()+0.5`).
    #[cfg(test)]
    fn next_delay(&mut self, rng: &mut impl rand::RngExt) -> Duration {
        self.next_delay_capped(DERP_BACKOFF_MAX, rng)
    }

    /// The next backoff delay capped at `max`, advancing the counter.
    fn next_delay_capped(&mut self, max: Duration, rng: &mut impl rand::RngExt) -> Duration {
        // n² growth on a 10ms base, saturating so a long outage can't overflow the multiply.
        let base_ms = u64::from(self.n)
            .saturating_mul(u64::from(self.n))
            .saturating_mul(10);
        let capped = Duration::from_millis(base_ms).min(max);
        self.n = self.n.saturating_add(1);
        let factor = rng.random::<f64>() + 0.5;
        capped.mul_f64(factor)
    }
}

/// Compute the bounded staggered reconnect sleep after a DERP `FrameType::Restarting` frame:
/// `reconnect_in + uniform_jitter(0..=try_for)`, clamped to `[100 ms, 60 s]`.
fn restarting_reconnect_delay(
    reconnect_in: Duration,
    try_for: Duration,
    rng: &mut impl rand::RngExt,
) -> Duration {
    ts_derp::ReceivedMessage::staggered_reconnect_delay(reconnect_in, try_for, rng.random::<f64>())
}

/// Consumes derp map updates and spawns a task per region that runs an underlay transport.
/// Also consumes home derp indications (for this node) to notify the relevant task that it
/// should keep the transport awake even if there is no traffic.
///
/// Other than the home task (which is always kept alive to receive packets), the transport
/// tasks keep the connection alive as long as there is traffic sent or received, and for a
/// short grace period afterward. Connections are otherwise closed not in use.
pub struct Multiderp {
    env: Env,
    dataplane: ActorRef<DataplaneActor>,
    derps: HashMap<RegionId, RegionEntry>,
    /// Cached region info from the last derp map, so a `send_disco` to a not-yet-connected
    /// region can re-enter [`Multiderp::ensure_region`] with the region's servers.
    regions: HashMap<RegionId, DerpRegion>,
    current_home_derp: Option<RegionId>,
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    peer_db_epoch: Arc<std::sync::atomic::AtomicU64>,
    /// Observed DERP routes: the region we last *received* a frame from each peer on. Mirrors Go
    /// magicsock's `c.derpRoute` (`wgengine/magicsock/derp.go`), whose doc says it lets a node
    /// "learn the DERP home upon getting the first connection … help nodes from a slow or
    /// misbehaving control plane." When the netmap carries no home region for a peer (common on a
    /// self-hosted control plane that doesn't echo `preferred_derp`), [`RouteUpdater`] consults this
    /// so a peer that has reached us over some region becomes reachable on that same region — the
    /// rendezvous holds because the peer is demonstrably listening there. Region runners write it
    /// live (each knows its own region + the inbound peer id); pruned to the live netmap on each
    /// peer-state update so a departed peer's route can't pin a stale region forever.
    observed_routes: Arc<RwLock<HashMap<PeerId, RegionId>>>,
    /// The direct underlay socket, installed by [`crate::direct::DirectManager`] once it binds.
    ///
    /// A live handle (shared `RwLock`) so a disco frame (e.g. a `CallMeMaybe`) relayed to us over
    /// DERP can be demuxed and routed into the magicsock — letting it learn a peer's candidate
    /// endpoints and open a direct path even when the peer can only reach us over the relay. `None`
    /// until the direct manager binds (or permanently if its bind failed, in which case relayed
    /// disco frames are simply forwarded to the dataplane as before — they decode as junk there
    /// and are dropped). Region tasks read it live, so regions spawned before the sock is set pick
    /// it up once available.
    direct_sock: Arc<RwLock<Option<Arc<MagicSock>>>>,
    /// Cached DNS resolution for `UseDns` STUN hostnames (e.g. private DERPs), keyed by
    /// `(hostname, stun_port)` -> `(recorded_at, resolved_ok, addrs)`.
    stun_dns_cache: Arc<StdMutex<StunDnsCacheMap>>,
    /// Sorted list of currently configured DERP region IDs for TCP-TLS `:443` stall rotation.
    available_regions: Arc<RwLock<Vec<u16>>>,
    tasks: JoinSet<()>,
}

struct RegionEntry {
    transport_id: UnderlayTransportId,
    home_derp: watch::Sender<bool>,
    region_tx: watch::Sender<Arc<DerpRegion>>,
    /// Sender for raw sealed disco frames (e.g. CallMeMaybe) to relay through this region's
    /// DERP client, keyed by the destination peer's node public key. Bounded; a dropped frame
    /// is retried on the next CallMeMaybe cadence.
    disco_tx: mpsc::Sender<(NodePublicKey, Vec<u8>)>,
    abort: tokio::task::AbortHandle,
}

impl Multiderp {
    #[tracing::instrument(skip_all, fields(region_id = %id))]
    async fn ensure_region(
        &mut self,
        id: RegionId,
        region: &DerpRegion,
        mut shutdown: watch::Receiver<bool>,
    ) {
        if let Some(existing) = self.derps.get(&id) {
            if existing.region_tx.borrow().as_ref() != region {
                existing.region_tx.send_replace(Arc::new(region.clone()));
                tracing::debug!(region_id = %id, "updated DERP region endpoints/certs");
            } else {
                tracing::trace!("region already existed");
            }
            return;
        }

        let region = Arc::new(region.clone());
        let (region_tx, mut region_rx) = watch::channel(region);
        let mut node_key_rx = self.env.watch_node_keys();

        let (transport_id, mut up, down) = match self
            .dataplane
            .ask(NewAuthenticatedUnderlayTransport)
            .await
        {
            Ok(val) => val,
            Err(SendError::ActorNotRunning(..) | SendError::ActorStopped) => {
                if !*shutdown.borrow() {
                    tracing::warn!(
                        region_id = %id,
                        "multiderp: dataplane stopped while setting up DERP region; skipping"
                    );
                }
                return;
            }
            // A transient mailbox-full / timeout (or handler) error must degrade a single region
            // rather than abort DERP setup for the whole node. Skip this region; it is re-attempted
            // on the next derp-map update or send_disco.
            Err(e) => {
                tracing::error!(error = %e, "multiderp: failed to set up DERP region; skipping");
                return;
            }
        };
        let (home_derp_tx, mut home_derp_rx) = watch::channel(false);
        let (disco_tx, mut disco_rx) = mpsc::channel::<(NodePublicKey, Vec<u8>)>(8);

        let peer_db = self.peer_db.clone();
        let peer_db_epoch = self.peer_db_epoch.clone();
        let direct_sock = self.direct_sock.clone();
        let observed_routes = self.observed_routes.clone();
        let available_regions = self.available_regions.clone();
        let task_env = self.env.clone();

        let abort = self.tasks.spawn(async move {
            let mut backoff = DerpBackoff::default();
            let mut consecutive_errors: u32 = 0;
            while !*shutdown.borrow() {
                let current_region = region_rx.borrow_and_update().clone();
                let keys = node_key_rx.borrow_and_update().clone();
                let node_key_watch_open = node_key_rx.has_changed().is_ok();
                let mut connected_at: Option<Instant> = None;
                let mut restarting_hint: Option<ts_derp::ReceivedMessage> = None;
                tokio::select! {
                    _ = shutdown.changed() => {
                        break;
                    },
                    res = node_key_rx.changed(), if node_key_watch_open => {
                        if res.is_ok() {
                            tracing::info!(region_id = %id, "node key rotated; reconnecting DERP client");
                            consecutive_errors = 0;
                            backoff.reset();
                        }
                    },
                    ret = run_derp_once(
                        id,
                        current_region.as_ref(),
                        keys,
                        &task_env,
                        &down,
                        &mut up,
                        &mut home_derp_rx,
                        &mut region_rx,
                        &mut disco_rx,
                        &peer_db,
                        &peer_db_epoch,
                        &direct_sock,
                        &observed_routes,
                        &available_regions,
                        &mut connected_at,
                        &mut restarting_hint,
                    ) => match ret {
                        // A clean return (e.g. the connection closed without error) resets the
                        // backoff so the next failure starts from the bottom of the schedule.
                        // If the server sent `FrameType::Restarting`, sleep the staggered window
                        // instead of reconnecting immediately at 0ms.
                        Ok(()) => {
                            if consecutive_errors > 0 {
                                tracing::info!(
                                    region_id = %id,
                                    consecutive_errors,
                                    "derp client recovered",
                                );
                                consecutive_errors = 0;
                            }
                            backoff.reset();
                            if let Some(ts_derp::ReceivedMessage::Restarting {
                                reconnect_in,
                                try_for,
                            }) = restarting_hint.take()
                            {
                                let delay = restarting_reconnect_delay(
                                    reconnect_in,
                                    try_for,
                                    &mut rand::rng(),
                                );
                                tracing::info!(
                                    region_id = %id,
                                    delay_ms = delay.as_millis() as u64,
                                    "derp server restarting; staggering reconnect"
                                );
                                if !*shutdown.borrow() {
                                    tokio::select! {
                                        _ = shutdown.changed() => break,
                                        _ = tokio::time::sleep(delay) => {}
                                    }
                                }
                            }
                        }
                        // On error, if the server preceded EOF with `FrameType::Restarting`, honor
                        // the bounded staggered reconnect window instead of error backoff or 0ms
                        // reconnect. Otherwise drain stale outbound frames on non-home regions and
                        // wait a jittered n² delay (5s max for home, 30s max for non-home).
                        Err(e) => {
                            if let Some(ts_derp::ReceivedMessage::Restarting {
                                reconnect_in,
                                try_for,
                            }) = restarting_hint.take()
                            {
                                backoff.reset();
                                consecutive_errors = 0;
                                let delay = restarting_reconnect_delay(
                                    reconnect_in,
                                    try_for,
                                    &mut rand::rng(),
                                );
                                tracing::info!(
                                    region_id = %id,
                                    delay_ms = delay.as_millis() as u64,
                                    "derp server closed after Restarting; staggering reconnect"
                                );
                                if !*shutdown.borrow() {
                                    tokio::select! {
                                        _ = shutdown.changed() => break,
                                        _ = tokio::time::sleep(delay) => {}
                                    }
                                }
                                continue;
                            }
                            if connected_at
                                .take()
                                .is_some_and(|t| t.elapsed() >= Duration::from_secs(60))
                            {
                                backoff.reset();
                                consecutive_errors = 0;
                            }
                            let is_home = *home_derp_rx.borrow();
                            if !is_home {
                                while up.try_recv().is_ok() {}
                                // Keep queued disco/CallMeMaybeVia frames; they are bounded and
                                // must be delivered after reconnect rather than silently dropped.
                            }
                            let max_backoff = if is_home {
                                DERP_BACKOFF_MAX
                            } else {
                                DERP_NON_HOME_BACKOFF_MAX
                            };
                            let delay = backoff.next_delay_capped(max_backoff, &mut rand::rng());
                            consecutive_errors = consecutive_errors.saturating_add(1);
                            if consecutive_errors == 1
                                || (is_home && consecutive_errors.is_power_of_two())
                            {
                                tracing::warn!(
                                    error = %e,
                                    region_id = %id,
                                    is_home,
                                    consecutive_errors,
                                    backoff_ms = delay.as_millis() as u64,
                                    "running derp client",
                                );
                            } else {
                                tracing::debug!(
                                    error = %e,
                                    region_id = %id,
                                    is_home,
                                    consecutive_errors,
                                    backoff_ms = delay.as_millis() as u64,
                                    "running derp client",
                                );
                            }
                            if !*shutdown.borrow() {
                                tokio::select! {
                                    _ = shutdown.changed() => break,
                                    _ = tokio::time::sleep(delay) => {}
                                }
                            }
                        }
                    },
                }

                if up.is_closed() {
                    tracing::warn!(region_id = %id, "underlay up channel closed!");
                    break;
                }

                if down.is_closed() {
                    tracing::warn!(region_id = %id, "underlay down channel closed!");
                    break;
                }

                if disco_rx.is_closed() {
                    tracing::warn!(region_id = %id, "disco relay channel closed!");
                    break;
                }
            }
        });

        self.derps.insert(
            id,
            RegionEntry {
                transport_id,
                home_derp: home_derp_tx,
                region_tx,
                disco_tx,
                abort,
            },
        );
    }
}

#[derive(Debug, Clone, Copy)]
pub struct TransportIdForRegion {
    pub id: RegionId,
}

#[derive(Debug, Clone, Copy)]
pub struct RegionForPeer {
    pub peer: PeerId,
}

#[derive(Debug, Clone)]
pub struct RegionForNode {
    pub node: NodePublicKey,
}

#[derive(Debug, Clone)]
pub struct RelayCodesForPeers {
    pub ids: Vec<PeerId>,
}

#[derive(Debug, Clone, Copy)]
pub struct StunServers;

pub struct SetDirectSock {
    pub sock: Arc<MagicSock>,
}

#[derive(Debug, Clone)]
pub struct SendDisco {
    pub peer: NodePublicKey,
    pub region: RegionId,
    pub frame: Vec<u8>,
}

/// Query all currently configured DERP region IDs (for TCP-TLS `:443` fallback region rotation).
#[derive(Debug, Clone, Copy)]
pub struct AvailableRegions;

impl Multiderp {
    fn tcp443_override_region(&self, disco: Option<ts_keys::DiscoPublicKey>) -> Option<RegionId> {
        let disco = disco?;
        let sock = poisoned_read(&self.direct_sock).clone()?;
        let id = sock.peer_tcp443_derp_region(&disco)?;
        let region = RegionId(core::num::NonZeroU32::new(u32::from(id))?);
        self.derps.contains_key(&region).then_some(region)
    }

    pub fn transport_id_for_region(&self, id: RegionId) -> Option<UnderlayTransportId> {
        Some(self.derps.get(&id)?.transport_id)
    }

    /// The relay region to reach `peer` on when the netmap carried no home region for it.
    ///
    /// Resolution order (mirrors Go's netmap-home → `derpRoute` learned route, plus a bounded
    /// last resort): an active TCP-TLS `:443` rotated region (when set and live), else an
    /// **observed** route (a region we have actually received a frame from this peer on — the
    /// peer is demonstrably listening there), else our **own current home region** as a last
    /// resort. The home-region fallback is a deliberate, interop-safe divergence from strict Go
    /// (which returns no route): it rendezvouses a *co-regional* peer — the dominant geo-close /
    /// same-tailnet deployment — even when a self-hosted control plane never echoes the peer's
    /// `preferred_derp`. If the peer is not connected to that region the DERP server simply drops
    /// the relayed frame (no host dial, no leak); it is strictly better than dropping the peer
    /// outright, and self-heals to the peer's real region the moment one is observed or the netmap
    /// supplies it. `None` only if we have learned no route *and* have no home region yet.
    pub fn region_for_peer(&self, peer: PeerId) -> Option<RegionId> {
        let (allowed, disco) = {
            let db = poisoned_read(&self.peer_db);
            match db.as_ref() {
                Some(d) if d.is_tunnel_peer_owner(peer) => {
                    (true, d.get(&peer).and_then(|(_, n)| n.disco_key))
                }
                _ => (false, None),
            }
        };
        if !allowed {
            return None;
        }
        if let Some(rot) = self.tcp443_override_region(disco) {
            return Some(rot);
        }
        let observed = poisoned_read(&self.observed_routes).get(&peer).copied();
        resolve_region_for_peer(observed, self.current_home_derp, |r| {
            self.derps.contains_key(&r)
        })
    }

    /// Like [`Multiderp::region_for_peer`] but keyed by node public key, for callers (the
    /// CallMeMaybe relay loop) that hold a `NodePublicKey` rather than a `PeerId`. Resolves the key
    /// to a `PeerId` via the peer db, then applies the same observed-route → home-region inference.
    /// `None` if the key isn't a current netmap member, or if no live region can be inferred.
    pub fn region_for_node(&self, node: NodePublicKey) -> Option<RegionId> {
        let (peer, disco) = {
            let db = poisoned_read(&self.peer_db);
            let db = db.as_ref()?;
            let (id, peer_node) = db.get(&node)?;
            if peer_node.expired || peer_node.unsigned_peer_api_only || !db.is_tunnel_peer_owner(id)
            {
                return None;
            }
            (id, peer_node.disco_key)
        };
        if let Some(rot) = self.tcp443_override_region(disco) {
            return Some(rot);
        }
        let observed = poisoned_read(&self.observed_routes).get(&peer).copied();
        resolve_region_for_peer(observed, self.current_home_derp, |r| {
            self.derps.contains_key(&r)
        })
    }

    /// Resolve each of the given peers to the DERP region **code** it relays through (Go
    /// `tailcfg.DERPRegion.RegionCode`, surfaced as `ipnstate.PeerStatus.Relay`). For each peer the
    /// home/observed region is inferred exactly as [`region_for_peer`](Self::region_for_peer), then
    /// mapped to its region code from the current derp map. A peer with no inferable region, or whose
    /// region has no known code, is omitted. Batched so a status snapshot resolves every relayed
    /// peer's code in one round-trip rather than one ask per peer.
    pub fn relay_codes_for_peers(&self, ids: Vec<PeerId>) -> HashMap<PeerId, String> {
        let observed = poisoned_read(&self.observed_routes);
        let peer_db = poisoned_read(&self.peer_db);
        let active_ids: Vec<PeerId> = ids
            .into_iter()
            .filter(|id| {
                peer_db
                    .as_ref()
                    .is_some_and(|db| db.is_tunnel_peer_owner(*id))
            })
            .collect();
        relay_codes_for_peers(
            &active_ids,
            |id| {
                peer_db
                    .as_ref()
                    .filter(|db| db.is_tunnel_peer_owner(id))
                    .and_then(|db| db.get(&id))
                    .filter(|(_, node)| !node.expired && !node.unsigned_peer_api_only)
                    .and_then(|(_, node)| {
                        self.tcp443_override_region(node.disco_key)
                            .or(node.derp_region)
                    })
                    .or_else(|| observed.get(&id).copied())
            },
            self.current_home_derp,
            |r| self.derps.contains_key(&r),
            |r| self.regions.get(&r).map(|reg| reg.info.code.clone()),
        )
    }

    /// STUN server addresses from the current derp map (prioritizing private Tier-1 regions >= 900
    /// and resolving uncached `UseDns` hostnames concurrently off the actor mailbox via `DelegatedReply`).
    pub fn stun_servers(
        &self,
        ctx: &mut Context<Self, DelegatedReply<(Vec<SocketAddr>,)>>,
    ) -> DelegatedReply<(Vec<SocketAddr>,)> {
        const DNS_CACHE_TTL: Duration = Duration::from_secs(5 * 60);
        const NEGATIVE_DNS_CACHE_TTL: Duration = Duration::from_secs(30);
        const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

        let allow_v6 = self.env.enable_ipv6;
        let mut regions: Vec<(RegionId, DerpRegion)> = self
            .regions
            .iter()
            .map(|(&id, r)| (id, r.clone()))
            .collect();
        // Probe Tier-1 private DERP regions (>= 900) first so their STUN endpoints never sit behind
        // public regions against MAX_STUN_IN_FLIGHT.
        regions.sort_by_key(|(id, _)| (id.0.get() < 900, id.0.get()));

        let dns_cache = self.stun_dns_cache.clone();
        let (delegated, reply_tx) = ctx.reply_sender();

        tokio::spawn(async move {
            let mut servers = Vec::new();
            let now = Instant::now();
            let mut to_lookup: Vec<(String, u16, bool, bool, bool)> = Vec::new();

            for (_id, region) in &regions {
                for srv in &region.servers {
                    let Some(stun_port) = srv.stun_port else {
                        continue;
                    };
                    if let ts_derp::IpUsage::FixedAddr(v4) = srv.ipv4
                        && ts_derp::dial::is_permitted_derp_dial_ip_with_loopback(
                            std::net::IpAddr::V4(v4),
                            &srv.hostname,
                            srv.allow_loopback_host,
                        )
                    {
                        servers.push(SocketAddr::V4(SocketAddrV4::new(v4, stun_port)));
                    }
                    if allow_v6
                        && let ts_derp::IpUsage::FixedAddr(v6) = srv.ipv6
                        && ts_derp::dial::is_permitted_derp_dial_ip_with_loopback(
                            std::net::IpAddr::V6(v6),
                            &srv.hostname,
                            srv.allow_loopback_host,
                        )
                    {
                        servers.push(SocketAddr::V6(SocketAddrV6::new(v6, stun_port, 0, 0)));
                    }

                    let want_dns_v4 = matches!(srv.ipv4, ts_derp::IpUsage::UseDns);
                    let want_dns_v6 = allow_v6 && matches!(srv.ipv6, ts_derp::IpUsage::UseDns);
                    if !(want_dns_v4 || want_dns_v6) || srv.hostname.is_empty() {
                        continue;
                    }

                    let cache_key = (srv.hostname.clone(), stun_port);
                    let cached = {
                        let guard = dns_cache.lock().unwrap_or_else(|p| p.into_inner());
                        guard.get(&cache_key).and_then(|(at, ok, addrs)| {
                            let ttl = if *ok {
                                DNS_CACHE_TTL
                            } else {
                                NEGATIVE_DNS_CACHE_TTL
                            };
                            (now.saturating_duration_since(*at) < ttl).then(|| addrs.clone())
                        })
                    };

                    if let Some(addrs) = cached {
                        for addr in addrs {
                            let family_ok = match addr {
                                SocketAddr::V4(_) => !matches!(srv.ipv4, ts_derp::IpUsage::Disable),
                                SocketAddr::V6(_) => {
                                    allow_v6 && !matches!(srv.ipv6, ts_derp::IpUsage::Disable)
                                }
                            };
                            if family_ok
                                && ts_derp::dial::is_permitted_derp_dial_ip_with_loopback(
                                    addr.ip(),
                                    &srv.hostname,
                                    srv.allow_loopback_host,
                                )
                                && !servers.contains(&addr)
                            {
                                servers.push(addr);
                            }
                        }
                    } else if to_lookup.len() < 32
                        && !to_lookup
                            .iter()
                            .any(|(h, p, _, _, _)| h == &srv.hostname && *p == stun_port)
                    {
                        to_lookup.push((
                            srv.hostname.clone(),
                            stun_port,
                            !matches!(srv.ipv4, ts_derp::IpUsage::Disable),
                            allow_v6 && !matches!(srv.ipv6, ts_derp::IpUsage::Disable),
                            srv.allow_loopback_host,
                        ));
                    }
                }
            }

            if !to_lookup.is_empty() {
                const MAX_STUN_DNS_CACHE_ENTRIES: usize = 256;
                const MAX_STUN_DNS_CONCURRENCY: usize = 8;
                let sem = Arc::new(tokio::sync::Semaphore::new(MAX_STUN_DNS_CONCURRENCY));
                let mut js = JoinSet::new();
                for (host, port, allow_v4, allow_v6_srv, allow_loopback_host) in to_lookup {
                    let sem = Arc::clone(&sem);
                    js.spawn(async move {
                        let _permit = sem.acquire_owned().await.ok();
                        let res = tokio::time::timeout(DNS_LOOKUP_TIMEOUT, async {
                            ts_http_util::lookup_host_marked(host.as_str(), port).await
                        })
                        .await;
                        (host, port, allow_v4, allow_v6_srv, allow_loopback_host, res)
                    });
                }

                while let Some(joined) = js.join_next().await {
                    let Ok((host, port, allow_v4, allow_v6_srv, allow_loopback_host, res)) = joined
                    else {
                        continue;
                    };
                    let (ok, addrs) = match res {
                        Ok(Ok(v)) => (!v.is_empty(), v),
                        Ok(Err(e)) => {
                            tracing::debug!(%host, error = %e, "STUN DNS lookup failed");
                            (false, Vec::new())
                        }
                        Err(_) => {
                            tracing::debug!(%host, "STUN DNS lookup timed out");
                            (false, Vec::new())
                        }
                    };
                    let allowed_addrs: Vec<SocketAddr> = addrs
                        .into_iter()
                        .filter(|a| {
                            ts_derp::dial::is_permitted_derp_dial_ip_with_loopback(
                                a.ip(),
                                &host,
                                allow_loopback_host,
                            )
                        })
                        .collect();
                    {
                        let mut cache = dns_cache.lock().unwrap_or_else(|p| p.into_inner());
                        let now_ins = Instant::now();
                        if cache.len() >= MAX_STUN_DNS_CACHE_ENTRIES
                            && !cache.contains_key(&(host.clone(), port))
                        {
                            cache.retain(|_, (at, ok_flag, _)| {
                                let ttl = if *ok_flag {
                                    DNS_CACHE_TTL
                                } else {
                                    NEGATIVE_DNS_CACHE_TTL
                                };
                                now_ins.saturating_duration_since(*at) < ttl
                            });
                            if cache.len() >= MAX_STUN_DNS_CACHE_ENTRIES
                                && let Some(oldest) = cache
                                    .iter()
                                    .min_by_key(|(_, (at, _, _))| *at)
                                    .map(|(k, _)| k.clone())
                            {
                                cache.remove(&oldest);
                            }
                        }
                        cache.insert((host, port), (now_ins, ok, allowed_addrs.clone()));
                    }
                    for addr in allowed_addrs {
                        let family_ok = match addr {
                            SocketAddr::V4(_) => allow_v4,
                            SocketAddr::V6(_) => allow_v6_srv,
                        };
                        if family_ok && !servers.contains(&addr) {
                            servers.push(addr);
                        }
                    }
                }
            }

            if let Some(tx) = reply_tx {
                tx.send((servers,));
            }
        });

        delegated
    }

    /// Install the direct underlay socket so disco frames (e.g. a `CallMeMaybe`) relayed to us
    /// over DERP can be demuxed into the magicsock (see [`Multiderp::direct_sock`]).
    ///
    /// Sent once by [`crate::direct::DirectManager`] after it binds. Region tasks read the handle
    /// live, so this takes effect on regions already running as well as ones spawned later.
    pub fn set_direct_sock(&mut self, sock: Arc<MagicSock>) {
        *poisoned_write(&self.direct_sock) = Some(sock);
    }

    /// Relay a raw sealed disco frame (e.g. a CallMeMaybe) to `peer` through DERP region `region`.
    ///
    /// Wakes the region's connection if it is not currently established (the queued frame counts
    /// as activity). Returns `false` when the frame was not queued (unknown/not-yet-established
    /// region, full/closed per-region queue, or a peer that is no longer a valid tunnel owner) so
    /// the caller can retry on its next cadence instead of silently losing the announcement.
    pub async fn send_disco(
        &mut self,
        peer: NodePublicKey,
        region: RegionId,
        frame: Vec<u8>,
    ) -> bool {
        let admitted = {
            let db = poisoned_read(&self.peer_db);
            db.as_ref().is_some_and(|d| {
                d.get(&peer)
                    .is_some_and(|(id, _)| d.is_tunnel_peer_owner(id))
            })
        };
        if !admitted {
            tracing::trace!("dropping disco relay to expired or unsigned peer");
            return false;
        }
        let Some(region_info) = self.regions.get(&region).cloned() else {
            tracing::warn!(region_id = %region, "no derp region info, dropping disco frame");
            return false;
        };

        self.ensure_region(region, &region_info, self.env.shutdown.clone())
            .await;

        let Some(entry) = self.derps.get(&region) else {
            tracing::warn!(region_id = %region, "region not established, dropping disco frame");
            return false;
        };

        if let Err(e) = entry.disco_tx.try_send((peer, frame)) {
            tracing::trace!(error = %e, region_id = %region, "disco relay queue full or closed, dropping frame");
            return false;
        }
        true
    }
}

impl Message<TransportIdForRegion> for Multiderp {
    type Reply = Option<UnderlayTransportId>;

    async fn handle(
        &mut self,
        msg: TransportIdForRegion,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.transport_id_for_region(msg.id)
    }
}

impl Message<RegionForPeer> for Multiderp {
    type Reply = Option<RegionId>;

    async fn handle(
        &mut self,
        msg: RegionForPeer,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.region_for_peer(msg.peer)
    }
}

impl Message<RegionForNode> for Multiderp {
    type Reply = Option<RegionId>;

    async fn handle(
        &mut self,
        msg: RegionForNode,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.region_for_node(msg.node)
    }
}

impl Message<RelayCodesForPeers> for Multiderp {
    type Reply = HashMap<PeerId, String>;

    async fn handle(
        &mut self,
        msg: RelayCodesForPeers,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.relay_codes_for_peers(msg.ids)
    }
}

impl Message<StunServers> for Multiderp {
    type Reply = DelegatedReply<(Vec<SocketAddr>,)>;

    async fn handle(
        &mut self,
        _msg: StunServers,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.stun_servers(ctx)
    }
}

impl Message<SetDirectSock> for Multiderp {
    type Reply = ();

    async fn handle(&mut self, msg: SetDirectSock, _ctx: &mut Context<Self, Self::Reply>) {
        self.set_direct_sock(msg.sock);
    }
}

impl Message<SendDisco> for Multiderp {
    type Reply = bool;

    async fn handle(&mut self, msg: SendDisco, _ctx: &mut Context<Self, Self::Reply>) -> bool {
        self.send_disco(msg.peer, msg.region, msg.frame).await
    }
}

impl Message<AvailableRegions> for Multiderp {
    type Reply = Vec<u16>;

    async fn handle(&mut self, _: AvailableRegions, _ctx: &mut Context<Self, Self::Reply>) -> Vec<u16> {
        let mut ids: Vec<u16> = self
            .regions
            .keys()
            .filter_map(|r| u16::try_from(r.0.get()).ok())
            .collect();
        ids.sort_unstable();
        ids
    }
}

/// Collect the v4 STUN server addresses from a set of derp regions, for leak-safe single-socket
/// STUN.
///
/// **Anti-leak gate — do not loosen.** Only [`ts_derp::IpUsage::FixedAddr`] v4 servers with a
/// `stun_port` are emitted. `UseDns` (and `Disable`) servers are deliberately skipped: resolving a
/// STUN server hostname would be a DNS query and a second egress path, defeating the whole point of
/// probing from the one bound underlay socket. A future reader must not "fix" this to include
/// `UseDns` servers — that would reintroduce the DNS-leak path. Extracted as a free function so the
/// filtering can be unit-tested directly against `ServerConnInfo` fixtures.
#[cfg(test)]
fn stun_servers_from_regions<'a>(
    regions: impl IntoIterator<Item = &'a DerpRegion>,
) -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    for region in regions {
        for srv in &region.servers {
            let Some(stun_port) = srv.stun_port else {
                continue;
            };
            if let ts_derp::IpUsage::FixedAddr(v4) = srv.ipv4 {
                servers.push(SocketAddr::V4(SocketAddrV4::new(v4, stun_port)));
            }
        }
    }
    servers
}

/// Read a [`RwLock`], recovering from poisoning rather than propagating the panic.
///
/// These locks guard a wholesale-replaced snapshot (the peer db, or the direct socket handle) with
/// no cross-field invariant a mid-write panic could leave half-applied. Recovering (rather than
/// `.unwrap()`) keeps a single panicking task from poisoning the lock and cascade-killing every
/// region runner that reads it — that would collapse all DERP relaying instead of failing closed.
fn poisoned_read<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Write-lock counterpart of [`poisoned_read`]; same poison-recovery rationale.
fn poisoned_write<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The relay region to reach a peer whose netmap entry carried no home region: prefer an `observed`
/// route (a region we've received a frame from this peer on — it's listening there), else our own
/// `home` region as a last resort. Only a region with a live transport task (`region_is_live`) is
/// returned — a region whose `ensure_region` hasn't run yet has no `transport_id` for the route
/// updater to map, so offering it would just produce a no-route drop a step later; skipping it lets
/// the caller fall through cleanly (and the periodic recompute retries once the task is up).
/// Extracted as a pure function so the resolution order is unit-testable without the actor/lock
/// machinery. See [`Multiderp::region_for_peer`] for the full rationale (Go `derpRoute` parity + the
/// bounded home-region divergence).
fn resolve_region_for_peer(
    observed: Option<RegionId>,
    home: Option<RegionId>,
    region_is_live: impl Fn(RegionId) -> bool,
) -> Option<RegionId> {
    // A stale `observed` route (e.g. recorded on a region a later DERPMap removed) must not mask
    // the `home` fallback: filter observed for liveness first, and only then fall back to home
    // (`[3B-9]`).
    observed
        .filter(|r| region_is_live(*r))
        .or_else(|| home.filter(|r| region_is_live(*r)))
}

/// Resolve each peer to the DERP region **code** it relays through, composing
/// [`resolve_region_for_peer`] (peer → region) with a region → code lookup. A peer with no inferable
/// live region, or whose region has no known code, is omitted. Extracted as a pure function (the
/// closures supply the observed-route, home-region, liveness, and code lookups) so the composition is
/// unit-testable without standing up the actor + its locks. Backs `ipnstate.PeerStatus.Relay`.
fn relay_codes_for_peers(
    ids: &[PeerId],
    observed: impl Fn(PeerId) -> Option<RegionId>,
    home: Option<RegionId>,
    region_is_live: impl Fn(RegionId) -> bool,
    region_code: impl Fn(RegionId) -> Option<String>,
) -> HashMap<PeerId, String> {
    ids.iter()
        .filter_map(|&id| {
            let region = resolve_region_for_peer(observed(id), home, &region_is_live)?;
            Some((id, region_code(region)?))
        })
        .collect()
}

/// Record that a frame from `peer` arrived on region `region` (Go `derpRoute` learning), updating
/// `routes` only when the mapping actually changes — so a steady stream of frames from a peer on its
/// established region doesn't churn the write lock. Returns `true` iff the map was modified (the
/// caller logs on a genuine change). Extracted from `run_derp_once` so the learn→resolve round-trip
/// is unit-testable without the async DERP runner: a recorded route is exactly what
/// [`resolve_region_for_peer`]'s `observed` arm later consumes.
fn record_observed_route_checked(
    routes: &RwLock<HashMap<PeerId, RegionId>>,
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    peer: PeerId,
    region: RegionId,
) -> bool {
    // Read fast-path: a steady stream of frames on an already-recorded region must not churn the
    // write lock (`[3A-9]`). Re-check under the write lock to keep the change detection race-free.
    if poisoned_read(routes).get(&peer) == Some(&region) {
        return false;
    }
    let mut routes = poisoned_write(routes);
    if routes.get(&peer) == Some(&region) {
        return false;
    }
    // Revalidate under the `observed_routes -> peer_db` lock order (same as
    // `relay_codes_for_peers`) so a peer removed by a concurrent netmap swap cannot be re-added
    // after `Multiderp::handle` pruned it.
    let active = {
        let db = poisoned_read(peer_db);
        db.as_ref().is_some_and(|db| {
            db.get(&peer).is_some_and(|(id, node)| {
                !node.expired && !node.unsigned_peer_api_only && db.is_tunnel_peer_owner(id)
            })
        })
    };
    if !active {
        return false;
    }
    routes.insert(peer, region);
    true
}

#[cfg(test)]
fn record_observed_route(
    routes: &RwLock<HashMap<PeerId, RegionId>>,
    peer: PeerId,
    region: RegionId,
) -> bool {
    let mut routes = poisoned_write(routes);
    if routes.get(&peer) == Some(&region) {
        return false;
    }
    routes.insert(peer, region);
    true
}

/// The node key of the peer a DERP frame arrived from — Go's `derpNodeSrc`.
///
/// The DERP transport is wrapped in [`PeerDbLookup`], so a received batch names its sender as a
/// [`PeerId`]; this maps that back to the node key the relay actually delivered it under. Extracted
/// as a free function (rather than going through the `PeerLookup` impl inline) so the relayed-disco
/// demux reads as "resolve the DERP sender", which is what it is.
///
/// `None` means the peer is not in the current netmap snapshot, which is exactly Go's zero
/// `derpNodeSrc`: an unnameable sender. There is nobody to bind its call-me-maybes to and nobody
/// to address a pong to, so its batch skips the magicsock entirely.
#[cfg(test)]
fn node_key_for_peer(peer_db: &RwLock<Option<Arc<PeerDb>>>, id: PeerId) -> Option<NodePublicKey> {
    let epoch = std::sync::atomic::AtomicU64::new(1);
    ts_transport::PeerLookup::<PeerId, NodePublicKey>::lookup_key(
        &CachedPeerDbLookup::new(peer_db, &epoch),
        id,
    )
}

const PEER_LOOKUP_CACHE_SLOTS: usize = 8;

struct PeerLookupCacheState {
    epoch: u64,
    next: usize,
    entries: [Option<(PeerId, NodePublicKey)>; PEER_LOOKUP_CACHE_SLOTS],
}

struct CachedPeerDbLookup<'a> {
    peer_db: &'a RwLock<Option<Arc<PeerDb>>>,
    epoch: &'a std::sync::atomic::AtomicU64,
    cache: StdMutex<PeerLookupCacheState>,
    #[cfg(test)]
    hits: std::sync::atomic::AtomicUsize,
}

impl<'a> CachedPeerDbLookup<'a> {
    fn new(
        peer_db: &'a RwLock<Option<Arc<PeerDb>>>,
        epoch: &'a std::sync::atomic::AtomicU64,
    ) -> Self {
        Self {
            peer_db,
            epoch,
            cache: StdMutex::new(PeerLookupCacheState {
                epoch: 0,
                next: 0,
                entries: [None; PEER_LOOKUP_CACHE_SLOTS],
            }),
            #[cfg(test)]
            hits: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    #[cfg(test)]
    fn cache_hits(&self) -> usize {
        self.hits.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn record_hit(&self, db_epoch: u64, id: PeerId, key: NodePublicKey) {
        let mut guard = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        if guard.epoch != db_epoch {
            guard.entries = [None; PEER_LOOKUP_CACHE_SLOTS];
            guard.next = 0;
            guard.epoch = db_epoch;
        }
        if !guard
            .entries
            .iter()
            .flatten()
            .any(|(eid, ekey)| *eid == id && *ekey == key)
        {
            let slot = guard.next;
            guard.entries[slot] = Some((id, key));
            guard.next = (slot + 1) % PEER_LOOKUP_CACHE_SLOTS;
        }
    }

    fn sync_epoch(&self, db_epoch: u64) {
        let mut guard = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        if guard.epoch != db_epoch {
            guard.entries = [None; PEER_LOOKUP_CACHE_SLOTS];
            guard.next = 0;
            guard.epoch = db_epoch;
        }
    }
}

impl ts_transport::PeerLookup<PeerId, NodePublicKey> for CachedPeerDbLookup<'_> {
    fn lookup_key(&self, id: PeerId) -> Option<NodePublicKey> {
        let cur_epoch = self.epoch.load(std::sync::atomic::Ordering::Acquire);
        {
            let guard = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            if guard.epoch == cur_epoch {
                for (eid, ekey) in guard.entries.iter().flatten() {
                    if *eid == id {
                        #[cfg(test)]
                        self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        return Some(*ekey);
                    }
                }
            }
        }

        let (resolved, db_epoch) = {
            let db = poisoned_read(self.peer_db);
            let db_epoch = self.epoch.load(std::sync::atomic::Ordering::Acquire);
            let res = db.as_ref().and_then(|db| {
                let (_, node) = db.get(&id)?;
                if node.expired || node.unsigned_peer_api_only || !db.is_tunnel_peer_owner(id) {
                    return None;
                }
                Some(node.node_key)
            });
            (res, db_epoch)
        };
        if let Some(key) = resolved {
            self.record_hit(db_epoch, id, key);
        } else {
            self.sync_epoch(db_epoch);
        }
        resolved
    }
}

impl ts_transport::PeerLookup<NodePublicKey, PeerId> for CachedPeerDbLookup<'_> {
    fn lookup_key(&self, key: NodePublicKey) -> Option<PeerId> {
        let cur_epoch = self.epoch.load(std::sync::atomic::Ordering::Acquire);
        {
            let guard = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            if guard.epoch == cur_epoch {
                for (eid, ekey) in guard.entries.iter().flatten() {
                    if *ekey == key {
                        #[cfg(test)]
                        self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        return Some(*eid);
                    }
                }
            }
        }

        let (resolved, db_epoch) = {
            let db = poisoned_read(self.peer_db);
            let db_epoch = self.epoch.load(std::sync::atomic::Ordering::Acquire);
            let res = db.as_ref().and_then(|db| {
                let (id, node) = db.get(&key)?;
                if node.expired || node.unsigned_peer_api_only || !db.is_tunnel_peer_owner(id) {
                    return None;
                }
                Some(id)
            });
            (res, db_epoch)
        };
        if let Some(id) = resolved {
            self.record_hit(db_epoch, id, key);
        } else {
            self.sync_epoch(db_epoch);
        }
        resolved
    }
}

impl<From, To> ts_transport::PeerLookup<From, To> for &CachedPeerDbLookup<'_>
where
    for<'a> CachedPeerDbLookup<'a>: ts_transport::PeerLookup<From, To>,
{
    fn lookup_key(&self, from: From) -> Option<To> {
        (**self).lookup_key(from)
    }
}

/// Rotate TCP-TLS `:443` DERP region for any fallback-latched peer whose outbound DERP send
/// stalled/failed, even during total UDP blackholes (`!have_reflexive`), and wake `RouteUpdater`.
fn maybe_rotate_tcp443_on_derp_stall(
    peer_ids: &[PeerId],
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    direct_sock: &RwLock<Option<Arc<MagicSock>>>,
    available_regions: &RwLock<Vec<u16>>,
    env: &Env,
) {
    let Some(sock) = poisoned_read(direct_sock).clone() else {
        return;
    };
    if !sock.has_tcp443_fallback() {
        return;
    }
    let available = poisoned_read(available_regions).clone();
    if available.is_empty() {
        return;
    }
    let discos: Vec<ts_keys::DiscoPublicKey> = {
        let db = poisoned_read(peer_db);
        let Some(db) = db.as_ref() else {
            return;
        };
        peer_ids
            .iter()
            .filter_map(|pid| db.get(pid).and_then(|(_, node)| node.disco_key))
            .collect()
    };
    let mut rotated = false;
    for disco in discos {
        if sock.is_peer_in_tcp443_fallback(&disco)
            && sock
                .rotate_peer_tcp443_derp_region(&disco, &available)
                .is_some()
        {
            rotated = true;
        }
    }
    if rotated {
        env.direct_path_changed.notify_one();
    }
}

#[allow(clippy::too_many_arguments)]
#[tracing::instrument(skip_all, fields(region_id = %id), name = "derp runner")]
async fn run_derp_once(
    id: RegionId,
    region: &DerpRegion,
    keys: NodeKeyPair,
    env: &Env,
    to_dataplane: &UnderlayToDataplane,
    from_dataplane: &mut UnderlayFromDataplane,
    home_derp_rx: &mut watch::Receiver<bool>,
    region_rx: &mut watch::Receiver<Arc<DerpRegion>>,
    disco_rx: &mut mpsc::Receiver<(NodePublicKey, Vec<u8>)>,
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    peer_db_epoch: &std::sync::atomic::AtomicU64,
    direct_sock: &RwLock<Option<Arc<MagicSock>>>,
    observed_routes: &RwLock<HashMap<PeerId, RegionId>>,
    available_regions: &RwLock<Vec<u16>>,
    connected_at: &mut Option<Instant>,
    restarting_hint: &mut Option<ts_derp::ReceivedMessage>,
) -> Result<(), ts_derp::Error> {
    // A non-home DERP connection is closed after this long without activity, matching wireguard-go's
    // `derpInactiveCleanupTime = 60 * time.Second` (wgengine/magicsock/derp.go).
    const INACTIVITY_TIMEOUT: Duration = Duration::from_secs(60);
    const HOME_PING_INTERVAL: Duration = Duration::from_secs(10);
    const HOME_PONG_TIMEOUT: Duration = Duration::from_secs(5);
    const DERP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
    const DERP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

    *connected_at = None;
    let mut pending = None;
    let mut pending_disco = None;

    tracing::trace!("waiting for packet activity or for this to become home derp");

    while !*home_derp_rx.borrow_and_update() {
        tokio::select! {
            _ = region_rx.changed() => {
                return Ok(());
            }
            _ = home_derp_rx.changed() => {
                tracing::trace!(is_home_derp = *home_derp_rx.borrow());
            },

            from_net = from_dataplane.recv() => {
                let Some(pkt) = from_net else {
                    return Ok(());
                };
                tracing::trace!("received packet to send");
                pending = Some(pkt);
                break;
            }

            disco = disco_rx.recv() => {
                let Some(frame) = disco else {
                    return Ok(());
                };
                tracing::trace!("received disco frame to relay, waking connection");
                pending_disco = Some(frame);
                break;
            }
        }
    }

    tracing::trace!("establishing derp connection");

    // Hold the client in an `Arc` so we can both wrap a clone with the PeerId<->NodeKey
    // lookup (for dataplane traffic) and keep a raw handle for `send_one` (disco frames
    // addressed directly by node public key, bypassing the PeerId mapping).
    let client = match tokio::time::timeout(
        DERP_CONNECT_TIMEOUT,
        ts_derp::DefaultClient::connect(&region.servers, &keys),
    )
    .await
    .map_err(|_| {
        ts_derp::Error::IoFailure(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "DERP connect/handshake timeout",
        ))
    }) {
        Ok(Ok(c)) => c,
        Ok(Err(e)) | Err(e) => {
            if let Some((peer_id, _)) = pending.as_ref() {
                maybe_rotate_tcp443_on_derp_stall(
                    &[*peer_id],
                    peer_db,
                    direct_sock,
                    available_regions,
                    env,
                );
            }
            return Err(e);
        }
    };
    *connected_at = Some(Instant::now());
    let client = Arc::new(client);
    let mut pong_rx = client.take_pong_rx();
    let peer_lookup = CachedPeerDbLookup::new(peer_db, peer_db_epoch);
    let transport = client.clone().with_key_lookup(&peer_lookup);

    if let Some(pending) = pending {
        let pending_peer = pending.0;
        tracing::trace!("sending queued packet");
        let send_res = tokio::time::timeout(DERP_WRITE_TIMEOUT, transport.send([pending]))
            .await
            .map_err(|_| {
                ts_derp::Error::IoFailure(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "DERP write timeout",
                ))
            });
        let (sent_pkts, sent_bytes) = client.take_sent_counts();
        ts_magicsock::record_derp_send(sent_pkts, sent_bytes);
        if let Err(e) = send_res.and_then(|r| r) {
            maybe_rotate_tcp443_on_derp_stall(
                &[pending_peer],
                peer_db,
                direct_sock,
                available_regions,
                env,
            );
            return Err(e);
        }
    }

    if let Some((node_key, frame)) = pending_disco {
        tracing::trace!("relaying queued disco frame");
        let send_res = tokio::time::timeout(DERP_WRITE_TIMEOUT, client.send_one(node_key, &frame))
            .await
            .map_err(|_| {
                ts_derp::Error::IoFailure(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "DERP disco write timeout",
                ))
            });
        let (sent_pkts, sent_bytes) = client.take_sent_counts();
        ts_magicsock::record_derp_send(sent_pkts, sent_bytes);
        send_res??;
    }

    let mut last_activity = Instant::now();
    let mut ping_interval = tokio::time::interval(HOME_PING_INTERVAL);
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume the immediate tick so the first keepalive fires after 10s.
    ping_interval.tick().await;
    let mut pong_seq_baseline: Option<u64> = None;
    let mut pong_deadline: Option<tokio::time::Instant> = None;

    loop {
        let span = tracing::trace_span!("derp_loop");
        if let Some(base) = pong_seq_baseline
            && client.rx_seq() > base
        {
            pong_seq_baseline = None;
            pong_deadline = None;
        }

        let is_home = *home_derp_rx.borrow();
        let inactivity_timeout = (!is_home).then(|| last_activity + INACTIVITY_TIMEOUT);

        // Unbiased (random branch order): a continuous inbound DERP stream must not starve
        // region changes, server pongs, disco sends or outbound dataplane traffic.
        tokio::select! {
            from_derp = transport.recv() => {
                last_activity = Instant::now();
                pong_seq_baseline = None;
                pong_deadline = None;
                if let Some(msg) = client.take_restarting() {
                    *restarting_hint = Some(msg);
                }

                // Inbound disco-over-DERP demux (npts-C2). A peer that can only reach us over
                // the relay (e.g. symmetric NAT on both sides) sends its CallMeMaybe over DERP;
                // it arrives here interleaved with WireGuard data. Route disco frames into the
                // magicsock so it can learn the peer's candidate endpoints and open a direct
                // path; everything else goes to the dataplane unchanged.
                //
                // Anti-leak: a relayed frame has no real UDP source, so nothing is ever learned
                // from or sent to an address here. CallMeMaybe / CallMeMaybeVia are acted on,
                // and a Ping is answered with a pong sent back to the peer's node key on this
                // same DERP connection (see `MagicSock::handle_relayed_disco`). If the direct
                // socket isn't bound yet (or its bind failed), disco frames fall through to the
                // dataplane as before, where they decode as junk and are dropped. That startup
                // window self-heals: the peer re-sends CallMeMaybe on its own advertise cadence,
                // so a dropped frame here is recovered on the next round, not a lost hole-punch.
                // Snapshot the direct-sock handle once for the whole batch (it changes at most
                // once, when the direct manager installs it). See `demux_relayed_disco` for the
                // filtering this feeds.
                let sock = poisoned_read(direct_sock).clone();
                for ret in from_derp.batch_iter() {
                    let (peer_id, pkts) = ret?;

                    // The node key of the DERP connection this batch arrived on — Go's
                    // `derpNodeSrc`. `transport` mapped it down to a `PeerId` on the way in;
                    // map it back, because a CallMeMaybe{Via} carries no node key of its own
                    // and the relay source is the only thing its sealing disco key can be
                    // bound to — and because a pong has to be addressed to it. `None` (the
                    // peer left the netmap between the frame arriving and this lookup) is Go's
                    // zero `derpNodeSrc`: there is nobody to answer or to learn from, so the
                    // batch skips the magicsock entirely, as it does when no direct socket is
                    // installed, and nothing is sent back.
                    let derp_node_src =
                        ts_transport::PeerLookup::<PeerId, NodePublicKey>::lookup_key(
                            &peer_lookup,
                            peer_id,
                        );

                    let RelayedDemux {
                        data,
                        replies,
                        rx_pkts,
                        rx_bytes,
                    } = match derp_node_src {
                        Some(node_key) => {
                            if record_observed_route_checked(observed_routes, peer_db, peer_id, id) {
                                tracing::trace!(parent: &span, %peer_id, region_id = %id, "learned observed derp route for peer");
                                env.direct_path_changed.notify_one();
                            }
                            let src = DerpSource { node_key, region_id: id.0.get() };
                            demux_relayed_disco(pkts, sock.as_deref(), src).await
                        }
                        None => RelayedDemux {
                            data: Vec::new(),
                            replies: Vec::new(),
                            rx_pkts: 0,
                            rx_bytes: 0,
                        },
                    };
                    ts_magicsock::record_derp_recv(rx_pkts, rx_bytes);

                    // Replies (pongs to relayed pings) go back on this region's connection,
                    // the one the ping arrived on — upstream answers on the same DERP address.
                    for (to, frame) in replies {
                        tracing::trace!(parent: &span, %peer_id, "relaying disco reply over derp");
                        let send_res =
                            tokio::time::timeout(DERP_WRITE_TIMEOUT, client.send_one(to, &frame))
                                .await
                                .map_err(|_| {
                                    ts_derp::Error::IoFailure(std::io::Error::new(
                                        std::io::ErrorKind::TimedOut,
                                        "DERP disco reply write timeout",
                                    ))
                                });
                        let (sent_pkts, sent_bytes) = client.take_sent_counts();
                        ts_magicsock::record_derp_send(sent_pkts, sent_bytes);
                        send_res??;
                    }

                    if data.is_empty() {
                        continue;
                    }

                    tracing::trace!(parent: &span, %peer_id, len = data.len(), "packet from derp server");

                    let Ok(()) = to_dataplane.send((peer_id, data)) else {
                        tracing::error!(parent: &span, "underlay receive channel closed");
                        return Ok(());
                    };
                }
            },

            _ = client.rx_notified(), if pong_seq_baseline.is_some() => {
                if let Some(base) = pong_seq_baseline
                    && client.rx_seq() > base
                {
                    pong_seq_baseline = None;
                    pong_deadline = None;
                }
            },

            Some(payload) = async {
                match pong_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                let pong = ts_derp::frame::Pong { payload };
                tokio::time::timeout(DERP_WRITE_TIMEOUT, client.send_frame(&pong))
                    .await
                    .map_err(|_| ts_derp::Error::IoFailure(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "DERP pong write timeout",
                    )))??;
            },

            _ = region_rx.changed() => {
                tracing::info!(region_id = %id, "DERP region map changed; reconnecting");
                return Ok(());
            },

            disco = disco_rx.recv() => {
                last_activity = Instant::now();

                let Some((node_key, frame)) = disco else {
                    tracing::warn!(parent: &span, "disco relay queue closed");
                    return Ok(());
                };

                tracing::trace!(parent: &span, "relaying disco frame over derp");
                let send_res =
                    tokio::time::timeout(DERP_WRITE_TIMEOUT, client.send_one(node_key, &frame))
                        .await
                        .map_err(|_| {
                            ts_derp::Error::IoFailure(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "DERP disco write timeout",
                            ))
                        });
                let (sent_pkts, sent_bytes) = client.take_sent_counts();
                ts_magicsock::record_derp_send(sent_pkts, sent_bytes);
                send_res??;
            },

            from_net = from_dataplane.recv() => {
                last_activity = Instant::now();

                let Some(from_net) = from_net else {
                    tracing::warn!(parent: &span, "transport queue closed");
                    return Ok(());
                };

                const MAX_OUTBOUND_BATCHES: usize = 32;
                let mut outbound_batches = Vec::with_capacity(4);
                let mut total_pkts = from_net.1.len();
                outbound_batches.push(from_net);
                while total_pkts < ts_derp::MAX_WRITE_COALESCE_FRAMES
                    && outbound_batches.len() < MAX_OUTBOUND_BATCHES
                {
                    let Ok((next_peer, mut next_pkts)) = from_dataplane.try_recv() else {
                        break;
                    };
                    total_pkts = total_pkts.saturating_add(next_pkts.len());
                    if let Some((last_peer, last_pkts)) = outbound_batches.last_mut()
                        && *last_peer == next_peer
                    {
                        last_pkts.append(&mut next_pkts);
                        ts_packet::pool::recycle_packet_vec(next_pkts);
                    } else {
                        outbound_batches.push((next_peer, next_pkts));
                    }
                }

                tracing::trace!(
                    parent: &span,
                    batches = outbound_batches.len(),
                    packets = total_pkts,
                    "packets to derp server"
                );

                let batch_peers: Vec<PeerId> = outbound_batches.iter().map(|(p, _)| *p).collect();
                let send_res =
                    tokio::time::timeout(DERP_WRITE_TIMEOUT, transport.send(outbound_batches))
                        .await
                        .map_err(|_| {
                            ts_derp::Error::IoFailure(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "DERP data write timeout",
                            ))
                        });
                let (sent_pkts, sent_bytes) = client.take_sent_counts();
                ts_magicsock::record_derp_send(sent_pkts, sent_bytes);
                if let Err(e) = send_res.and_then(|r| r) {
                    maybe_rotate_tcp443_on_derp_stall(
                        &batch_peers,
                        peer_db,
                        direct_sock,
                        available_regions,
                        env,
                    );
                    return Err(e);
                }
            },

            _ = option_timeout(inactivity_timeout) => {
                if !*home_derp_rx.borrow_and_update() {
                    tracing::trace!(parent: &span, "timed out and not home derp, closing derp conn");
                    return Ok(());
                }
            },

            _ = home_derp_rx.changed() => {
                let is_home_now = *home_derp_rx.borrow_and_update();
                if !is_home_now {
                    pong_seq_baseline = None;
                    pong_deadline = None;
                }
                tracing::trace!(is_home_derp = is_home_now);
            },

            _ = ping_interval.tick(), if is_home && pong_deadline.is_none() => {
                let seq_before = client.rx_seq();
                let payload: [u8; 8] = rand::rng().random();
                let ping_res = tokio::time::timeout(DERP_WRITE_TIMEOUT, client.send_ping(payload)).await;
                match ping_res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        tracing::warn!(
                            region_id = %id,
                            error = %e,
                            "home DERP ping failed; reconnecting and triggering re-measure"
                        );
                        let _ = env.publish(crate::derp_latency::MeasureNow).await;
                        return Err(e);
                    }
                    Err(_) => {
                        tracing::warn!(
                            region_id = %id,
                            "home DERP ping write timed out; reconnecting and triggering re-measure"
                        );
                        let _ = env.publish(crate::derp_latency::MeasureNow).await;
                        return Err(ts_derp::Error::IoFailure(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "home DERP keepalive ping write timeout",
                        )));
                    }
                }
                pong_seq_baseline = Some(seq_before);
                pong_deadline = Some(tokio::time::Instant::now() + HOME_PONG_TIMEOUT);
            },

            _ = async {
                if let Some(d) = pong_deadline {
                    tokio::time::sleep_until(d).await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if pong_deadline.is_some() => {
                if pong_seq_baseline.is_some_and(|b| client.rx_seq() <= b) {
                    tracing::warn!(
                        region_id = %id,
                        "home DERP ping watchdog timed out; reconnecting and triggering re-measure"
                    );
                    let _ = env.publish(crate::derp_latency::MeasureNow).await;
                    return Err(ts_derp::Error::IoFailure(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "home DERP keepalive pong timeout",
                    )));
                }
                pong_seq_baseline = None;
                pong_deadline = None;
            },
        }
    }
}

/// What [`demux_relayed_disco`] split a DERP batch into.
struct RelayedDemux {
    /// Frames for the dataplane.
    data: Vec<ts_packet::PacketMut>,
    /// Sealed disco frames to send back over the same DERP connection, with their destination.
    replies: Vec<(NodePublicKey, Vec<u8>)>,
    /// Total inbound frames received in this batch (data + relayed disco).
    rx_pkts: u64,
    /// Total inbound payload bytes received in this batch.
    rx_bytes: u64,
}

/// Demux a batch of frames received from a DERP server (all from `src`), routing relayed disco
/// frames into the direct socket and returning the remaining (WireGuard data) frames to forward to
/// the dataplane, plus any disco replies to send back on this region.
///
/// A peer reachable only over the relay (e.g. symmetric NAT on both ends) sends its `CallMeMaybe`
/// — or, when it has a UDP relay server to offer, its `CallMeMaybeVia` — over DERP; both are
/// interleaved with WireGuard data on this path, as is the disco ping of a peer's `tailscale ping`
/// while the two nodes are on DERP. Each frame that [`ts_magicsock::looks_like_disco`] is handed
/// to [`MagicSock::handle_relayed_disco`] and dropped from the data stream (the magicsock learns
/// the peer's candidate endpoints, starts a peer-relay bind handshake, or seals a pong). Everything
/// else — and *all* frames when no direct socket is installed — is returned unchanged for the
/// dataplane.
///
/// A Geneve-encapsulated disco frame does not start with the disco magic, so it is never handed to
/// the magicsock and goes to the dataplane like any non-disco frame. That is upstream's
/// `processDERPReadResult`, which only passes a frame to `handleDiscoMessage` when it is disco and
/// not Geneve-encapsulated ("We should never receive Geneve-encapsulated disco over DERP"); it is
/// also why a Geneve-framed ping over DERP is never ponged.
///
/// `src` names the peer whose DERP connection delivered this batch (Go's `derpNodeSrc`) and the
/// region it came in on. It is carried down rather than discarded because a CallMeMaybe{Via}
/// carries no node key of its own: the relay source is the only identity the message's sealing
/// disco key can be bound to, and the only handle on the sender's capability version. A pong is
/// addressed to the same key.
///
/// Anti-leak: a relayed frame has no real UDP source, so no reply ever goes to an address — a
/// pong goes to the source node key, over DERP.
async fn demux_relayed_disco(
    pkts: impl IntoIterator<Item = ts_packet::PacketMut>,
    sock: Option<&MagicSock>,
    src: DerpSource,
) -> RelayedDemux {
    let mut demux = RelayedDemux {
        data: Vec::new(),
        replies: Vec::new(),
        rx_pkts: 0,
        rx_bytes: 0,
    };
    for mut pkt in pkts {
        demux.rx_pkts += 1;
        demux.rx_bytes = demux.rx_bytes.saturating_add(pkt.len() as u64);
        if ts_magicsock::looks_like_disco(pkt.as_ref())
            && let Some(sock) = sock
        {
            // Consumed as a relayed disco frame; keep it off the dataplane.
            match sock.handle_relayed_disco(pkt.as_mut(), src).await {
                RelayedDisco::Consumed => {}
                RelayedDisco::Reply { to, frame } => demux.replies.push((to, frame)),
            }
            continue;
        }
        demux.data.push(pkt);
    }
    demux
}

async fn option_timeout(duration: Option<Instant>) {
    match duration {
        Some(dur) => tokio::time::sleep_until(dur.into()).await,
        None => core::future::pending().await,
    }
}

impl Actor for Multiderp {
    // The third arg is the home-region cell the control runner writes (the smoothed
    // `report.PreferredDERP`). The runner is the single home authority; we react to its selection
    // rather than picking home off the raw DERP-latency measurement (Go drives both the control
    // advertisement and the local DERP connection from the same smoothed value).
    type Args = (
        Env,
        ActorRef<DataplaneActor>,
        watch::Receiver<Option<RegionId>>,
    );
    type Error = Error;

    async fn on_start(
        (env, dataplane, home_region_rx): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;
        env.subscribe::<Arc<PeerState>>(&slf).await?;
        env.subscribe::<DerpLatencyMeasurement>(&slf).await?;

        // Bridge the home-region watch cell onto a `SetHomeRegion` message. A `watch` carries no
        // self-delivery, so a small task forwards each change to this actor; it ends when the cell's
        // sender (the control runner) drops, and is held in `tasks` so it cannot outlive the actor.
        let mut tasks = JoinSet::new();
        tasks.spawn({
            let slf = slf.clone();
            let mut rx = home_region_rx;
            async move {
                // Deliver the initial value, then every subsequent change.
                loop {
                    let home = *rx.borrow_and_update();
                    if slf.tell(SetHomeRegion(home)).await.is_err() {
                        break; // actor gone
                    }
                    if rx.changed().await.is_err() {
                        break; // control runner (sender) dropped
                    }
                }
            }
        });

        Ok(Self {
            env,
            dataplane,
            peer_db: Default::default(),
            peer_db_epoch: Arc::new(std::sync::atomic::AtomicU64::new(1)),
            direct_sock: Default::default(),
            stun_dns_cache: Default::default(),
            observed_routes: Default::default(),
            available_regions: Default::default(),
            derps: Default::default(),
            regions: Default::default(),
            tasks,
            current_home_derp: None,
        })
    }
}

impl Message<Arc<ts_control::StateUpdate>> for Multiderp {
    type Reply = ();

    #[tracing::instrument(skip_all, name = "multiderp map update")]
    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let Some(derp_map) = &msg.derp else {
            return;
        };

        // Prune regions removed from `DERPMap` (`[L-09b]`): abort their background client task,
        // drop their underlay transport queue from `DataplaneActor`, and clear stale observed routes.
        let removed_ids: Vec<RegionId> = self
            .regions
            .keys()
            .copied()
            .filter(|id| !derp_map.contains_key(id))
            .collect();
        if !removed_ids.is_empty() {
            for id in &removed_ids {
                self.regions.remove(id);
                if let Some(entry) = self.derps.remove(id) {
                    entry.abort.abort();
                    drop(
                        self.dataplane
                            .tell(crate::dataplane::RemoveUnderlayTransport(
                                entry.transport_id,
                            ))
                            .await,
                    );
                }
            }
            poisoned_write(&self.observed_routes).retain(|_, r| derp_map.contains_key(r));
        }
        while self.tasks.try_join_next().is_some() {}

        for (id, region) in derp_map {
            self.regions.insert(*id, region.clone());
            self.ensure_region(*id, region, self.env.shutdown.clone())
                .await;

            // If this is the home region and it was just started, it needs to be notified that it's
            // the home region.
            if let Some(home_derp) = self.current_home_derp
                && *id == home_derp
                && let Some(derp) = self.derps.get_mut(&home_derp)
            {
                derp.home_derp.send_replace(true);
            }
        }
        let mut ids: Vec<u16> = self
            .regions
            .keys()
            .filter_map(|r| u16::try_from(r.0.get()).ok())
            .collect();
        ids.sort_unstable();
        *poisoned_write(&self.available_regions) = ids;
        self.env.direct_path_changed.notify_one();
    }
}

impl Message<Arc<PeerState>> for Multiderp {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        // Swap `peer_db` before retaining `observed_routes` so concurrent region readers cannot
        // validate a departed peer against the stale db and re-insert it after `retain`.
        let had_previous = {
            let mut db = poisoned_write(&self.peer_db);
            let had = db.replace(msg.peers.clone()).is_some();
            self.peer_db_epoch
                .fetch_add(1, std::sync::atomic::Ordering::Release);
            had
        };
        if msg.liveness_only && had_previous {
            return;
        }
        poisoned_write(&self.observed_routes).retain(|peer_id, _| {
            msg.peers.get(peer_id).is_some_and(|(id, node)| {
                !node.expired && !node.unsigned_peer_api_only && msg.peers.is_tunnel_peer_owner(id)
            })
        });
    }
}

/// The home-DERP transition implied by a newly-selected home region, given the current home.
#[derive(Debug, PartialEq, Eq)]
enum HomeTransition {
    /// The selection is the region that is already home — leave the always-on connection untouched
    /// (sticky). Demoting and re-promoting here would briefly clear the home flag and arm the
    /// inactivity timeout.
    Unchanged,
    /// The home region changed. `demote` is the previous home to turn off (`None` on the first
    /// selection); the new home is promoted by the caller.
    Changed { demote: Option<RegionId> },
}

/// Decide the home-DERP transition for a newly-selected `selected` home region against the
/// `current` home. Pure (no I/O) so the stickiness rule is unit-testable: a re-selection of the
/// same region must be `Unchanged` (Go magicsock keeps the home connection always-on across
/// same-region re-selection), and only a genuine change demotes the old home.
fn home_transition(current: Option<RegionId>, selected: RegionId) -> HomeTransition {
    if current == Some(selected) {
        HomeTransition::Unchanged
    } else {
        HomeTransition::Changed { demote: current }
    }
}

/// Control-runner-selected home DERP region (Go `report.PreferredDERP`). Delivered from the
/// `home_region` watch cell via the bridge task spawned in [`Multiderp`]'s `on_start`. `None` means
/// "no home selected yet" (no measurements); `Some(id)` is the smoothed home the control runner also
/// advertised to the control plane, so the local relay and the advertised home always agree.
#[derive(Debug, Clone, Copy)]
struct SetHomeRegion(Option<RegionId>);

impl Message<SetHomeRegion> for Multiderp {
    type Reply = ();

    async fn handle(&mut self, msg: SetHomeRegion, _ctx: &mut Context<Self, Self::Reply>) {
        let Some(id) = msg.0 else {
            // No home selected (e.g. measurements went empty). Leave the current home connection as
            // it is rather than tearing it down — Go likewise keeps the last home until a new one is
            // chosen, and a transient empty measurement must not drop the relay.
            return;
        };

        match home_transition(self.current_home_derp, id) {
            // Re-selecting the *same* home region is a no-op: the existing always-on connection must
            // stay sticky. (A same-region re-selection that demoted then re-promoted would leave the
            // home flag `false` mid-cycle and arm the inactivity timeout — dropping the home DERP
            // connection. Go's magicsock keeps the selected home connection always-on across
            // re-selection of the same region.)
            HomeTransition::Unchanged => {}
            HomeTransition::Changed { demote } => {
                // Demote the previous home (if any) before promoting the new one.
                if let Some(old) = demote
                    && let Some(derp) = self.derps.get_mut(&old)
                {
                    derp.home_derp.send_replace(false);
                }

                self.current_home_derp = Some(id);
                if let Some(derp) = self.derps.get_mut(&id) {
                    derp.home_derp.send_replace(true);
                } else if let Some(region) = self.regions.get(&id).cloned() {
                    // The home region has no runner yet (its measurement may not have opened one, or
                    // the home arrived before the derp map). Open it, then flag it home: a freshly
                    // `ensure_region`'d runner starts with `home_derp = false` (it does NOT read
                    // `current_home_derp`), so without this follow-up the new home would arm the
                    // non-home inactivity timeout and could drop the connection while idle.
                    self.ensure_region(id, &region, self.env.shutdown.clone())
                        .await;
                    if let Some(derp) = self.derps.get_mut(&id) {
                        derp.home_derp.send_replace(true);
                    }
                }

                tracing::info!(region_id = %id, "new home derp region selected (from control runner)");
                self.env.direct_path_changed.notify_one();
            }
        }
    }
}

impl Message<DerpLatencyMeasurement> for Multiderp {
    type Reply = ();

    async fn handle(&mut self, msg: DerpLatencyMeasurement, _ctx: &mut Context<Self, Self::Reply>) {
        // The measurement no longer selects the home region — that is the control runner's job (it
        // applies the netcheck `bestRecent` + hysteresis smoothing and publishes the chosen region
        // via the `home_region` watch cell, handled by `SetHomeRegion` above). Mirrors Go, where the
        // single smoothed `report.PreferredDERP` drives BOTH the control advertisement and the local
        // DERP connection; picking home off the raw per-cycle `measurement.first()` here let the
        // relay flap on jitter and disagree with the home advertised to control.
        //
        // We still ensure a region runner exists for every measured region (cached in `regions` from
        // the derp map) so a region later selected as home — or needed for a peer — already has, or
        // can lazily open, its connection.
        for result in msg.measurement.as_ref() {
            if let Some(region) = self.regions.get(&result.id).cloned() {
                self.ensure_region(result.id, &region, self.env.shutdown.clone())
                    .await;
            }
        }
    }
}

#[cfg(test)]
mod tests;
