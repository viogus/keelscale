//! Peer-relay server attachment, DERP disco `0x08`/`0x09` endpoint allocation, and quality/cost
//! smart UDP leg selection (`Direct` vs `PeerRelay`).

use core::net::{IpAddr, SocketAddr};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use tokio::sync::Notify;
use ts_keys::{DiscoPublicKey, NodePublicKey};

use super::*;
use crate::{
    quality::{
        ActiveUdpLeg, DEFAULT_DIRECT_COST_PERMILLE, DEFAULT_RELAY_COST_PERMILLE,
        DEFAULT_RELAY_HOP_OVERHEAD_MS, PathPolicy, ProbeQuality, choose_udp_leg_with_mtu,
    },
    relay::MAX_RELAY_SLOTS_PER_PEER,
    relay_server::UdpRelayServer,
};

/// Authorizes an inbound DERP `AllocateUDPRelayEndpointRequest` (`0x08`) from `requester_node`
/// asking to allocate a VNI session for `client_disco`.
///
/// Installed by `ts_runtime::direct` to enforce `tailscale.com/cap/relay` ACL `CapGrant`s and
/// netmap membership fail-closed.
pub type RelayAllocAuthorizer =
    Arc<dyn Fn(&NodePublicKey, &[DiscoPublicKey; 2]) -> bool + Send + Sync>;

/// Maximum concurrent in-flight outbound `AllocateUDPRelayEndpointRequest`s tracked per socket.
const MAX_PENDING_RELAY_ALLOCS: usize = 64;

/// Maximum buffered `CallMeMaybeVia` announcements awaiting DERP transmission.
const MAX_READY_VIA_ANNOUNCEMENTS: usize = 64;

/// Lifetime of an unanswered outbound `AllocateUDPRelayEndpointRequest`.
const PENDING_RELAY_ALLOC_TTL: Duration = Duration::from_secs(10);

/// Per-target-peer cooldown between successive outbound `AllocateUDPRelayEndpointRequest`s.
pub(crate) const RELAY_ALLOC_COOLDOWN: Duration = Duration::from_secs(5);

/// Minimum cooldown between re-selection attempts when a peer already holds a confirmed
/// `PeerRelay` leg that has degraded (`>= 15%` loss or `>= 320 ms` RTT).
const RELAY_RESELECT_COOLDOWN: Duration = Duration::from_secs(15);

/// Brief cold-start head start (`2.5s`) given to direct Disco probes on an idle-to-active edge
/// under `PathPolicy::Auto` / `DirectFirst` before requesting a `PeerRelay` allocation (skipped
/// when the peer has no direct candidates, its remembered direct path was already degraded, or
/// its remembered winning UDP leg was `PeerRelay`).
pub(crate) const COLD_START_DIRECT_GRACE: Duration = Duration::from_millis(2500);

/// Maximum retention (`1h`) for a peer's last confirmed `PathPolicy::Auto` winning UDP leg
/// (`Direct` vs `PeerRelay`) across long idle intervals where both `TRUST_DURATION` and
/// `REMEMBERED_QUALITY_MAX_AGE` lapsed.
pub(crate) const REMEMBERED_UDP_LEG_MAX_AGE: Duration = Duration::from_secs(3600);

/// Throttle interval (`60s`) between `remembered` timestamp refreshes while a peer stays on the
/// same winning UDP leg under `PathPolicy::Auto`, eliminating steady-state TX `HashMap` writes.
const REMEMBERED_UDP_LEG_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

/// Upper bound on tracked `remembered` UDP leg entries across active peers.
const MAX_REMEMBERED_UDP_LEGS: usize = 4096;

#[derive(Debug, Clone, Copy)]
pub(crate) struct ActiveLegEntry {
    pub(crate) leg: ActiveUdpLeg,
    pub(crate) remembered_at: Option<Instant>,
}

#[derive(Default)]
pub(crate) struct UdpLegState {
    pub(crate) active: HashMap<DiscoPublicKey, ActiveLegEntry>,
    pub(crate) remembered: HashMap<DiscoPublicKey, (ActiveUdpLeg, Instant)>,
}

impl UdpLegState {
    fn record_remembered(&mut self, peer: DiscoPublicKey, leg: ActiveUdpLeg, now: Instant) {
        if !self.remembered.contains_key(&peer) && self.remembered.len() >= MAX_REMEMBERED_UDP_LEGS
        {
            self.remembered.retain(|_, &mut (_, ts)| {
                now.saturating_duration_since(ts) < REMEMBERED_UDP_LEG_MAX_AGE
            });
            if self.remembered.len() >= MAX_REMEMBERED_UDP_LEGS
                && let Some(oldest) = self
                    .remembered
                    .iter()
                    .min_by_key(|(_, (_, ts))| *ts)
                    .map(|(&k, _)| k)
            {
                self.remembered.remove(&oldest);
            }
        }
        self.remembered.insert(peer, (leg, now));
    }
}

#[derive(Debug, Clone)]
pub(super) struct PendingRelayAlloc {
    pub(super) relay_server_disco: DiscoPublicKey,
    pub(super) target_peer_disco: DiscoPublicKey,
    pub(super) target_peer_node: NodePublicKey,
    pub(super) target_peer_region: Option<u32>,
    pub(super) sent_at: Instant,
}

/// A sealed `CallMeMaybeVia` (`0x07`) produced after a relay server answered our `0x08` allocation
/// request with `0x09`, ready for `DirectManager` to send over DERP to `target_node`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViaAnnouncement {
    pub target_peer_disco: DiscoPublicKey,
    pub target_node: NodePublicKey,
    pub target_region: Option<u32>,
    pub frame: Vec<u8>,
    /// Number of failed delivery attempts already made for this announcement.
    pub attempts: u32,
}

/// Concrete UDP destination chosen for outbound WireGuard datagrams to a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectedUdpLeg {
    Direct {
        addr: SocketAddr,
        local_ip: Option<IpAddr>,
        allow_gso: bool,
    },
    PeerRelay {
        addr: SocketAddr,
        vni: u32,
    },
}

/// Live quality snapshot for a peer's selected UDP leg (`Direct` or `PeerRelay`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerUdpPathSummary {
    pub leg: ActiveUdpLeg,
    pub addr: SocketAddr,
    pub vni: Option<u32>,
    pub relay_server_disco: Option<DiscoPublicKey>,
    pub ewma_rtt: Duration,
    pub loss_pct: u8,
    pub effective_score_ms: u64,
}

#[derive(Debug, Clone)]
struct TargetAllocWindow {
    window_start: Instant,
    servers: Vec<DiscoPublicKey>,
}

#[derive(Default)]
pub(super) struct RelayAllocState {
    pub(super) pending_by_gen: HashMap<u32, PendingRelayAlloc>,
    attempts_by_target: HashMap<DiscoPublicKey, TargetAllocWindow>,
    ready_via: VecDeque<ViaAnnouncement>,
}

impl RelayAllocState {
    fn prune(&mut self, now: Instant) {
        self.pending_by_gen
            .retain(|_, p| now.saturating_duration_since(p.sent_at) < PENDING_RELAY_ALLOC_TTL);
        let attempt_ttl = PENDING_RELAY_ALLOC_TTL.max(RELAY_RESELECT_COOLDOWN);
        self.attempts_by_target
            .retain(|_, w| now.saturating_duration_since(w.window_start) < attempt_ttl);
    }

    pub(super) fn retain_targets(&mut self, live: &std::collections::HashSet<DiscoPublicKey>) {
        self.pending_by_gen
            .retain(|_, p| live.contains(&p.target_peer_disco));
        self.attempts_by_target.retain(|k, _| live.contains(k));
        self.ready_via
            .retain(|v| live.contains(&v.target_peer_disco));
    }

    pub(super) fn clear(&mut self) {
        self.pending_by_gen.clear();
        self.attempts_by_target.clear();
        self.ready_via.clear();
    }
}

fn collect_usable_non_loopback_ips(
    iface_source: &crate::local_addrs::InterfaceAddrSource,
    extra: &[IpAddr],
) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut push_usable = |raw: IpAddr| {
        let ip = raw.to_canonical();
        let usable = match ip {
            IpAddr::V4(v4) => {
                !v4.is_loopback()
                    && !v4.is_link_local()
                    && !v4.is_unspecified()
                    && !v4.is_multicast()
                    && !v4.is_broadcast()
            }
            IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified() && !v6.is_multicast(),
        };
        if usable && !out.contains(&ip) {
            out.push(ip);
        }
    };
    if let Ok(ifaces) = iface_source() {
        for iface in ifaces {
            if iface.up && !iface.loopback_iface {
                push_usable(iface.ip);
            }
        }
    }
    for &ip in extra {
        push_usable(ip);
    }
    out
}

impl MagicSock {
    /// Builder: install the ACL capability authorizer for inbound `0x08` relay allocation requests.
    pub fn with_relay_alloc_authorizer(mut self, auth: RelayAllocAuthorizer) -> Self {
        self.relay_alloc_authorizer = Some(auth);
        self
    }

    /// Attach (or detach) a running [`UdpRelayServer`] on this node.
    pub fn set_relay_server(&self, server: Option<Arc<UdpRelayServer>>) {
        let mut slot = lock(&self.relay_server);
        if let Some(srv) = &server {
            srv.set_allow_private_addrs(self.allow_private_relay_addrs());
            srv.set_only_tcp_443(self.only_tcp_443());
            srv.set_local_header_mask(self.local_header_mask());
            let peers: Vec<DiscoPublicKey> = lock(&self.header_mask_peers).keys().copied().collect();
            for peer in peers {
                srv.set_peer_header_mask(peer, true);
            }
            let iface_src = Arc::clone(&self.interface_addrs);
            let reflexive_src = Arc::clone(&self.reflexive);
            let portmapped_src = Arc::clone(&self.portmapped);
            srv.ensure_local_self_ips(Arc::new(move || {
                let mut extra: Vec<IpAddr> = lock(&reflexive_src)
                    .addrs()
                    .into_iter()
                    .map(|sa| sa.ip())
                    .collect();
                if let Some((sa, exp)) = *lock(&portmapped_src)
                    && Instant::now() < exp
                {
                    extra.push(sa.ip());
                }
                collect_usable_non_loopback_ips(&iface_src, &extra)
            }));
        }
        *slot = server;
    }

    /// Re-key peer-relay path slots, active UDP leg hysteresis, and pending/attempt tracking
    /// when a peer rotates its active disco key (`[M-09]`).
    pub(super) fn migrate_disco_relay_state(
        &self,
        previous: &DiscoPublicKey,
        current: &DiscoPublicKey,
    ) {
        {
            let mut relay = lock(&self.relay_paths);
            relay.rekey_peer(previous, current);
            self.clear_relay_rx_cache();
        }
        self.leg_memory_epoch.fetch_add(1, Ordering::AcqRel);
        {
            let mut legs = lock(&self.udp_legs);
            if let Some(mut prev_entry) = legs.active.remove(previous) {
                prev_entry.remembered_at = None;
                legs.active.entry(*current).or_insert(prev_entry);
            }
            if let Some((prev_leg, prev_ts)) = legs.remembered.remove(previous) {
                legs.remembered
                    .entry(*current)
                    .and_modify(|(cur_leg, cur_ts)| {
                        if prev_ts > *cur_ts {
                            *cur_leg = prev_leg;
                            *cur_ts = prev_ts;
                        }
                    })
                    .or_insert((prev_leg, prev_ts));
            }
        }
        {
            let mut alloc = lock(&self.relay_alloc);
            for pending in alloc.pending_by_gen.values_mut() {
                if pending.target_peer_disco == *previous {
                    pending.target_peer_disco = *current;
                }
            }
            if let Some(win) = alloc.attempts_by_target.remove(previous) {
                alloc.attempts_by_target.entry(*current).or_insert(win);
            }
        }
        // Migrate the per-key DERP signal buckets so the rotated-in key keeps the rate state of
        // the rotated-out key instead of restarting at full burst (which would let a peer
        // rotation reset its own DERP signal budget) (`Dual 2B-5`). Keep the MINIMUM millitokens
        // when both keys have a bucket — the surviving budget must not exceed what the
        // exhausted key had left — and the LATEST timestamp so the refill clock stays monotonic.
        {
            let previous_cid = self.disco_replay_key(previous);
            let current_cid = self.disco_replay_key(current);
            let mut buckets = lock(&self.derp_signal_buckets);
            let moved: Vec<(u8, (u32, Instant))> = buckets
                .iter()
                .filter(|((cid, _), _)| *cid == previous_cid)
                .map(|((_, kind), v)| (*kind, *v))
                .collect();
            for (kind, v) in moved {
                buckets.remove(&(previous_cid, kind));
                buckets
                    .entry((current_cid, kind))
                    .and_modify(|(mt, last)| {
                        *mt = (*mt).min(v.0);
                        *last = (*last).max(v.1);
                    })
                    .or_insert(v);
            }
        }
    }

    /// All non-loopback, non-unspecified local interface IPs (regardless of
    /// `allow_private_relay_addrs`) used to reject relay self-loopback datagrams (`[M-07]`, `[L-04]`).
    pub fn local_non_loopback_ips(&self) -> Vec<IpAddr> {
        let extra: Vec<IpAddr> = self
            .self_endpoints()
            .into_iter()
            .map(|ep| ep.addr.ip())
            .collect();
        collect_usable_non_loopback_ips(&self.interface_addrs, &extra)
    }

    /// Return the currently attached [`UdpRelayServer`], if any.
    pub fn relay_server(&self) -> Option<Arc<UdpRelayServer>> {
        lock(&self.relay_server).clone()
    }

    /// Routable host + reflexive IP addresses suitable for dynamic `UdpRelayServer` advertisement.
    ///
    /// Excludes RFC 1918 private IPv4 and IPv6 ULA addresses unless
    /// [`allow_private_relay_addrs`](Self::allow_private_relay_addrs) is explicitly enabled.
    pub fn dynamic_relay_ips(&self) -> Vec<IpAddr> {
        if self.only_tcp_443() {
            return Vec::new();
        }
        const DYNAMIC_RELAY_IPS_CACHE_TTL: Duration = Duration::from_secs(5);
        let allow_private = self.allow_private_relay_addrs();
        let now = Instant::now();
        if let Some((cached_at, cached_priv, ref cached_ips)) =
            *lock(&self.cached_dynamic_relay_ips)
            && cached_priv == allow_private
            && now.saturating_duration_since(cached_at) < DYNAMIC_RELAY_IPS_CACHE_TTL
        {
            return cached_ips.clone();
        }
        let mut out = Vec::new();
        for ep in self.self_endpoints() {
            let ip = ep.addr.ip().to_canonical();
            let usable = match ip {
                IpAddr::V4(v4) => {
                    !v4.is_loopback()
                        && !v4.is_link_local()
                        && !v4.is_unspecified()
                        && !v4.is_multicast()
                        && !v4.is_broadcast()
                        && !crate::local_addrs::is_tailscale_ip(IpAddr::V4(v4))
                        && (allow_private || !v4.is_private())
                }
                IpAddr::V6(v6) => {
                    let is_ula = (v6.segments()[0] & 0xfe00) == 0xfc00;
                    let is_link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
                    !v6.is_loopback()
                        && !is_link_local
                        && !v6.is_unspecified()
                        && !v6.is_multicast()
                        && !crate::local_addrs::is_tailscale_ip(IpAddr::V6(v6))
                        && (allow_private || !is_ula)
                }
            };
            if usable && !out.contains(&ip) {
                out.push(ip);
            }
        }
        let mut cache = lock(&self.cached_dynamic_relay_ips);
        if self.only_tcp_443() {
            *cache = None;
            return Vec::new();
        }
        *cache = Some((now, allow_private, out.clone()));
        out
    }

    /// Set the UDP path selection policy (`Auto`, `DirectFirst`, `RelayPreferred`, `RelayOnly`).
    pub fn set_path_policy(&self, policy: PathPolicy) {
        let prev = PathPolicy::from_u8(self.path_policy.swap(policy.to_u8(), Ordering::AcqRel));
        let mut notify_idle = false;
        if !policy.allows_direct() {
            // Clear in-flight direct pings and untrust `best` so pongs dropped by `RelayOnly`'s
            // own inbound gate are never misattributed as network packet loss.
            let mut paths = lock(&self.paths);
            paths.invalidate_all_best();
            notify_idle = self.has_fast_work();
            self.has_pending_udp_rx.store(false, Ordering::Release);
            self.has_unanswered_direct_tx
                .store(false, Ordering::Release);
            self.has_probe_maintenance.store(false, Ordering::Release);
        } else {
            if !prev.allows_direct() {
                let mut paths = lock(&self.paths);
                for pp in paths.values_mut() {
                    pp.reset_ping_floors();
                }
                notify_idle = self.sync_fast_flags_locked(&paths, Self::clock_now());
            } else if prev != policy && self.has_probe_maintenance.load(Ordering::Acquire) {
                let paths = lock(&self.paths);
                notify_idle = self.sync_fast_flags_locked(&paths, Self::clock_now());
            }
        }
        if notify_idle {
            self.fast_idle_notify.notify_one();
        }
        if prev != policy {
            self.leg_memory_epoch.fetch_add(1, Ordering::AcqRel);
            {
                let mut legs = lock(&self.udp_legs);
                legs.remembered.clear();
                for entry in legs.active.values_mut() {
                    entry.remembered_at = None;
                }
            }
            self.path_confirmed_notify.notify_one();
            self.relay_standby_notify.notify_one();
        }
    }

    /// Current UDP path selection policy.
    pub fn path_policy(&self) -> PathPolicy {
        PathPolicy::from_u8(self.path_policy.load(Ordering::Acquire))
    }

    /// Override the relay cost multiplier in permille (`1000` = `1.0x`, `None` = policy default).
    pub fn set_relay_cost_permille(&self, cost_permille: Option<u32>) {
        let next = cost_permille.map(|v| v.max(1)).unwrap_or(0);
        let prev = self.relay_cost_permille.swap(next, Ordering::AcqRel);
        if prev != next {
            self.leg_memory_epoch.fetch_add(1, Ordering::AcqRel);
            {
                let mut legs = lock(&self.udp_legs);
                legs.remembered.clear();
                for entry in legs.active.values_mut() {
                    entry.remembered_at = None;
                }
            }
            self.path_confirmed_notify.notify_one();
            self.relay_standby_notify.notify_one();
        }
    }

    /// Current relay cost multiplier override in permille, if set.
    pub fn relay_cost_permille(&self) -> Option<u32> {
        match self.relay_cost_permille.load(Ordering::Acquire) {
            0 => None,
            nz => Some(nz),
        }
    }

    /// Permit RFC 1918 private LAN/VPC addresses as Peer Relay candidates (opt-in for intranet /
    /// VPC / OpenWrt / Docker deployments; loopback, link-local/metadata, multicast, broadcast, and
    /// overlay CGNAT remain strictly blocked).
    pub fn set_allow_private_relay_addrs(&self, allow: bool) {
        self.allow_private_relay_addrs
            .store(allow, Ordering::Relaxed);
        *lock(&self.cached_dynamic_relay_ips) = None;
        if let Some(srv) = self.relay_server() {
            srv.set_allow_private_addrs(allow);
        }
    }

    /// Whether RFC 1918 private LAN/VPC and non-Tailscale IPv6 ULA addresses are permitted as Peer
    /// Relay candidates.
    pub fn allow_private_relay_addrs(&self) -> bool {
        self.allow_private_relay_addrs.load(Ordering::Relaxed)
    }

    /// Whether `addr` is an RFC 1918 private IPv4 or non-Tailscale IPv6 ULA address admissible
    /// under [`allow_private_relay_addrs`](Self::allow_private_relay_addrs) (`[L-06]`).
    pub(super) fn is_allowed_private_relay_addr(&self, addr: &SocketAddr) -> bool {
        if !self.allow_private_relay_addrs() {
            return false;
        }
        let addr = canonical_socket_addr(*addr);
        if addr.port() == 0 {
            return false;
        }
        match addr.ip() {
            IpAddr::V4(ip) => {
                ip.is_private()
                    && !ip.is_loopback()
                    && !ip.is_link_local()
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_broadcast()
                    && !crate::local_addrs::is_tailscale_ip(IpAddr::V4(ip))
            }
            IpAddr::V6(ip) => {
                if !self.enable_ipv6 || !self.sends_ipv6() {
                    return false;
                }
                let is_ula = (ip.segments()[0] & 0xfe00) == 0xfc00;
                is_ula
                    && !ip.is_loopback()
                    && !ip.is_unicast_link_local()
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !crate::local_addrs::is_forbidden_v6_special(ip)
            }
        }
    }

    /// Select which confirmed UDP leg (`Direct` vs `PeerRelay`) should carry WireGuard packets for
    /// `peer` as of `now`, updating anti-flap hysteresis state.
    pub fn select_udp_leg(&self, peer: &DiscoPublicKey, now: Instant) -> Option<SelectedUdpLeg> {
        self.select_udp_leg_inner(peer, now, false, false, false)
            .map(|(leg, _)| leg)
    }

    /// Outbound WireGuard send variant of [`select_udp_leg`](Self::select_udp_leg): arms rapid
    /// blackhole monitoring on the leading edge when a direct path is chosen while no recent
    /// inbound direct packet was seen (`0` extra locks in steady-state bidirectional traffic).
    #[cfg(test)]
    pub(super) fn select_udp_leg_for_send(
        &self,
        peer: &DiscoPublicKey,
        now: Instant,
    ) -> Option<SelectedUdpLeg> {
        self.select_udp_leg_for_data_send(peer, now, true)
    }

    pub(super) fn select_udp_leg_for_data_send(
        &self,
        peer: &DiscoPublicKey,
        now: Instant,
        mark_mtu_data: bool,
    ) -> Option<SelectedUdpLeg> {
        self.select_udp_leg_inner(peer, now, true, mark_mtu_data, false)
            .map(|(leg, _)| leg)
    }

    /// Variant of [`select_udp_leg_for_data_send`](Self::select_udp_leg_for_data_send) also
    /// returning the effective `UDP_SEGMENT` payload cap (`0` if GSO is disabled/paced) from the
    /// same lock acquisition (`0` extra locks).
    pub(super) fn select_udp_leg_for_send_with_gso(
        &self,
        peer: &DiscoPublicKey,
        now: Instant,
        mark_mtu_data: bool,
    ) -> Option<(SelectedUdpLeg, usize)> {
        self.select_udp_leg_inner(peer, now, true, mark_mtu_data, true)
    }

    fn select_udp_leg_inner(
        &self,
        peer: &DiscoPublicKey,
        now: Instant,
        mark_tx: bool,
        mark_mtu_data: bool,
        for_batch_gso: bool,
    ) -> Option<(SelectedUdpLeg, usize)> {
        let epoch_before = self.leg_memory_epoch.load(Ordering::Acquire);
        let policy = self.path_policy();
        if self.only_tcp_443() {
            return None;
        }
        let relay_cost_override = self.relay_cost_permille();

        let mut tcp443_active = false;
        let mut tcp443_entered = false;
        let mut needs_tx_arm = false;
        let direct_snap: Option<(SocketAddr, Option<IpAddr>, bool, ProbeQuality, bool)> =
            if policy.allows_direct()
                || self.has_tcp443_fallback.load(Ordering::Acquire)
                || (mark_tx && mark_mtu_data)
            {
                let mut paths = lock(&self.paths);
                paths.get_mut(peer).and_then(|pp| {
                    if pp.tcp_fallback().is_active() {
                        tcp443_active = true;
                        return None;
                    }
                    if mark_tx && mark_mtu_data {
                        let rtt = pp
                            .best_quality(now)
                            .or_else(|| pp.remembered_direct_quality(now))
                            .and_then(|q| q.ewma_rtt());
                        pp.tcp_fallback_mut().record_udp_tx(now);
                        match pp.tcp_fallback_mut().poll_fallback(now, rtt) {
                            crate::path::tcp_fallback::Tcp443Action::EnterFallback => {
                                tcp443_active = true;
                                tcp443_entered = true;
                                return None;
                            }
                            crate::path::tcp_fallback::Tcp443Action::StayFallback => {
                                tcp443_active = true;
                                return None;
                            }
                            crate::path::tcp_fallback::Tcp443Action::UdpNormal => {}
                        }
                    }
                    if !policy.allows_direct() {
                        return None;
                    }
                    if mark_mtu_data {
                        pp.note_data_tx(now);
                    }
                    let (addr, local_ip, allow_gso, quality, mtu_bh) = pp.best_tx_snapshot(now)?;
                    if mark_tx
                        && !pp.is_heartbeat_disabled()
                        && !pp.has_unanswered_direct_tx()
                        && !pp.is_direct_rx_fresh(now)
                    {
                        needs_tx_arm = true;
                    }
                    Some((addr, local_ip, allow_gso, quality, mtu_bh))
                })
            } else {
                None
            };
        if tcp443_active {
            if tcp443_entered {
                self.has_tcp443_fallback.store(true, Ordering::Release);
            }
            if self.has_unanswered_relay_tx.load(Ordering::Acquire) {
                self.disarm_peer_relay_fast_failover(peer);
            }
            lock(&self.udp_legs).active.remove(peer);
            if tcp443_entered {
                self.path_confirmed_notify.notify_one();
            }
            return None;
        }

        let mut needs_relay_tx_arm = false;
        let silent = self.silent_disco.load(Ordering::Relaxed);
        let relay_snap: Option<(DiscoPublicKey, SocketAddr, u32, bool, ProbeQuality)> = {
            let mut relay = lock(&self.relay_paths);
            if mark_mtu_data {
                relay.note_peer_data_tx(peer, now);
            }
            relay.select_best_usable(peer, now).and_then(|rp| {
                let (addr, vni) = rp.usable(now)?;
                let allow_gso = !rp.confirmed_gso_disabled(addr);
                let quality = rp.usable_quality(now).unwrap_or_default();
                if mark_tx
                    && !silent
                    && !rp.has_unanswered_relay_tx()
                    && !rp.is_relay_rx_fresh(now)
                {
                    needs_relay_tx_arm = true;
                }
                Some((rp.endpoint.server_disco, addr, vni, allow_gso, quality))
            })
        };

        let chosen = {
            let mut legs = lock(&self.udp_legs);
            if self.only_tcp_443() {
                legs.active.remove(peer);
                legs.remembered.remove(peer);
                return None;
            }
            let prev = legs.active.get(peer).map(|e| e.leg);
            let chosen = choose_udp_leg_with_mtu(
                policy,
                relay_cost_override,
                direct_snap.map(|(_, _, _, q, _)| q),
                direct_snap.is_some_and(|(_, _, _, _, bh)| bh),
                relay_snap.map(|(_, _, _, _, q)| q),
                prev,
            );
            match chosen {
                Some(leg) => {
                    let record_auto = policy == PathPolicy::Auto;
                    let fast_hit = legs.active.get(peer).is_some_and(|e| {
                        e.leg == leg
                            && (!record_auto
                                || e.remembered_at.is_some_and(|ts| {
                                    now.saturating_duration_since(ts)
                                        < REMEMBERED_UDP_LEG_REFRESH_INTERVAL
                                }))
                    });
                    if !fast_hit && self.leg_memory_epoch.load(Ordering::Acquire) == epoch_before {
                        let rem_stamp = if record_auto {
                            legs.record_remembered(*peer, leg, now);
                            Some(now)
                        } else {
                            None
                        };
                        legs.active.insert(
                            *peer,
                            ActiveLegEntry {
                                leg,
                                remembered_at: rem_stamp,
                            },
                        );
                    }
                }
                None => {
                    if legs.active.contains_key(peer)
                        && self.leg_memory_epoch.load(Ordering::Acquire) == epoch_before
                    {
                        legs.active.remove(peer);
                    }
                }
            }
            chosen
        };

        let Some(chosen_leg) = chosen else {
            if self.has_unanswered_relay_tx.load(Ordering::Acquire) {
                self.disarm_peer_relay_fast_failover(peer);
            }
            if mark_tx && mark_mtu_data {
                let entered = {
                    let mut paths = lock(&self.paths);
                    paths.get_mut(peer).is_some_and(|pp| {
                        let rtt = pp.best_quality(now).and_then(|q| q.ewma_rtt());
                        pp.tcp_fallback_mut().record_udp_tx(now);
                        matches!(
                            pp.tcp_fallback_mut().poll_fallback(now, rtt),
                            crate::path::tcp_fallback::Tcp443Action::EnterFallback
                        )
                    })
                };
                if entered {
                    self.has_tcp443_fallback.store(true, Ordering::Release);
                    self.path_confirmed_notify.notify_one();
                }
            }
            return None;
        };

        match chosen_leg {
            ActiveUdpLeg::Direct => {
                if self.has_unanswered_relay_tx.load(Ordering::Acquire) {
                    self.disarm_peer_relay_fast_failover(peer);
                }
                if self.only_tcp_443() || !self.path_policy().allows_direct() {
                    return None;
                }
                let (addr, local_ip, allow_gso, _, _) = direct_snap?;
                let need_gso_cap = for_batch_gso && allow_gso;
                let mut gso_cap = 0usize;
                if needs_tx_arm || need_gso_cap {
                    let armed = {
                        let mut paths = lock(&self.paths);
                        if self.only_tcp_443() || !self.path_policy().allows_direct() {
                            return None;
                        }
                        if let Some(pp) = paths.get_mut(peer) {
                            if need_gso_cap {
                                gso_cap = pp.effective_gso_payload_cap(addr, now);
                            }
                            if needs_tx_arm && pp.note_direct_tx(now) {
                                self.has_unanswered_direct_tx.store(true, Ordering::Release);
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    };
                    if armed {
                        self.fast_failover_notify.notify_one();
                    }
                }
                Some((
                    SelectedUdpLeg::Direct {
                        addr,
                        local_ip,
                        allow_gso: if for_batch_gso {
                            allow_gso && gso_cap > 0
                        } else {
                            allow_gso
                        },
                    },
                    gso_cap,
                ))
            }
            ActiveUdpLeg::PeerRelay => {
                let (srv_disco, addr, vni, allow_gso, quality) = relay_snap?;
                if needs_relay_tx_arm {
                    let armed = {
                        let mut relay = lock(&self.relay_paths);
                        if self.only_tcp_443() || self.silent_disco.load(Ordering::Relaxed) {
                            false
                        } else {
                            let armed = relay
                                .get_slot_mut(peer, &srv_disco, vni)
                                .is_some_and(|rp| rp.note_relay_tx(now, false));
                            if armed {
                                self.has_unanswered_relay_tx.store(true, Ordering::Release);
                            }
                            armed
                        }
                    };
                    if armed {
                        self.fast_failover_notify.notify_one();
                    }
                }
                let relay_gso_cap = if allow_gso {
                    if quality.sample_count() > 0 && quality.is_relay_degraded() {
                        crate::path::gso::GSO_DEGRADED_PAYLOAD_CAP
                    } else {
                        crate::path::gso::GSO_HEALTHY_PAYLOAD_CAP
                    }
                } else {
                    0
                };
                Some((SelectedUdpLeg::PeerRelay { addr, vni }, relay_gso_cap))
            }
        }
    }

    /// Read-only twin of [`select_udp_leg`](Self::select_udp_leg): computes the current leg using
    /// the recorded hysteresis incumbent but never updates `active_udp_legs` or the relay
    /// incumbent slot. Diagnostics and status queries must use this instead of mutating
    /// data-plane selection state.
    pub fn peek_udp_leg(&self, peer: &DiscoPublicKey, now: Instant) -> Option<SelectedUdpLeg> {
        let policy = self.path_policy();
        if self.only_tcp_443() {
            return None;
        }
        if self.has_tcp443_fallback.load(Ordering::Acquire)
            && lock(&self.paths)
                .get(peer)
                .is_some_and(|pp| pp.tcp_fallback().is_active())
        {
            return None;
        }
        let relay_cost_override = self.relay_cost_permille();
        let direct_snap: Option<(SocketAddr, Option<IpAddr>, bool, ProbeQuality, bool)> =
            if policy.allows_direct() {
                lock(&self.paths)
                    .get(peer)
                    .and_then(|pp| pp.best_tx_snapshot(now))
            } else {
                None
            };
        let relay_snap: Option<(SocketAddr, u32, ProbeQuality)> = {
            let relay = lock(&self.relay_paths);
            relay.best_usable(peer, now).and_then(|rp| {
                let (addr, vni) = rp.usable(now)?;
                let quality = rp.usable_quality(now).unwrap_or_default();
                Some((addr, vni, quality))
            })
        };
        let prev = lock(&self.udp_legs).active.get(peer).map(|e| e.leg);
        let chosen = choose_udp_leg_with_mtu(
            policy,
            relay_cost_override,
            direct_snap.map(|(_, _, _, q, _)| q),
            direct_snap.is_some_and(|(_, _, _, _, bh)| bh),
            relay_snap.map(|(_, _, q)| q),
            prev,
        )?;
        match chosen {
            ActiveUdpLeg::Direct => {
                let (addr, local_ip, allow_gso, _, _) = direct_snap?;
                Some(SelectedUdpLeg::Direct {
                    addr,
                    local_ip,
                    allow_gso,
                })
            }
            ActiveUdpLeg::PeerRelay => {
                let (addr, vni, _) = relay_snap?;
                Some(SelectedUdpLeg::PeerRelay { addr, vni })
            }
        }
    }

    /// Whether `peer` currently has a usable UDP path (`Direct` or `PeerRelay`) under the active
    /// [`PathPolicy`]. Used by `RouteUpdater` / `DirectManager` to route WireGuard via `MagicSock`
    /// instead of DERP.
    pub fn has_udp_path(&self, peer: &DiscoPublicKey) -> bool {
        if self.only_tcp_443() {
            return false;
        }
        self.peek_udp_leg(peer, Self::clock_now()).is_some()
    }

    pub(crate) fn peek_remembered_udp_leg(
        &self,
        peer: &DiscoPublicKey,
        now: Instant,
    ) -> Option<ActiveUdpLeg> {
        lock(&self.udp_legs)
            .remembered
            .get(peer)
            .copied()
            .and_then(|(leg, ts)| {
                (now.saturating_duration_since(ts) < REMEMBERED_UDP_LEG_MAX_AGE).then_some(leg)
            })
    }

    /// Live summary of `peer`'s active UDP leg (`Direct` or `PeerRelay`), including EWMA RTT,
    /// rolling probe loss percentage, and effective quality/cost score.
    pub fn peer_udp_path_summary(&self, peer: &DiscoPublicKey) -> Option<PeerUdpPathSummary> {
        if self.only_tcp_443() {
            return None;
        }
        let now = Self::clock_now();
        let policy = self.path_policy();
        if self.only_tcp_443() {
            return None;
        }
        let relay_cost_override = self.relay_cost_permille();
        let leg = self.peek_udp_leg(peer, now)?;
        match leg {
            SelectedUdpLeg::Direct { addr, .. } => {
                let q = lock(&self.paths)
                    .get(peer)
                    .and_then(|pp| pp.best_quality(now))?;
                let ewma_rtt = q.ewma_rtt().unwrap_or(Duration::ZERO);
                let score = q
                    .effective_score_ms(DEFAULT_DIRECT_COST_PERMILLE, 0)
                    .unwrap_or(0);
                Some(PeerUdpPathSummary {
                    leg: ActiveUdpLeg::Direct,
                    addr,
                    vni: None,
                    relay_server_disco: None,
                    ewma_rtt,
                    loss_pct: q.loss_pct(),
                    effective_score_ms: score,
                })
            }
            SelectedUdpLeg::PeerRelay { addr, vni } => {
                let (server_disco, (u_addr, u_vni), q) = {
                    let relay = lock(&self.relay_paths);
                    relay
                        .slots(peer)
                        .iter()
                        .find(|rp| rp.usable(now) == Some((addr, vni)))
                        .or_else(|| relay.best_usable(peer, now))
                        .and_then(|rp| {
                            Some((
                                rp.endpoint.server_disco,
                                rp.usable(now)?,
                                rp.usable_quality(now)?,
                            ))
                        })?
                };
                let ewma_rtt = q.ewma_rtt().unwrap_or(Duration::ZERO);
                let (def_cost, hop) = match policy {
                    PathPolicy::RelayPreferred => (650, 0),
                    _ => (DEFAULT_RELAY_COST_PERMILLE, DEFAULT_RELAY_HOP_OVERHEAD_MS),
                };
                let score = q
                    .effective_score_ms(relay_cost_override.unwrap_or(def_cost), hop)
                    .unwrap_or(0);
                Some(PeerUdpPathSummary {
                    leg: ActiveUdpLeg::PeerRelay,
                    addr: u_addr,
                    vni: Some(u_vni),
                    relay_server_disco: Some(server_disco),
                    ewma_rtt,
                    loss_pct: q.loss_pct(),
                    effective_score_ms: score,
                })
            }
        }
    }

    /// Last-measured direct UDP quality score (`effective_score_ms`) for `peer`, retained across
    /// `TRUST_DURATION` idle lapses so `DirectManager` can rank idle relay servers by real
    /// historical RTT/loss rather than falling back to `NodePublicKey` sort order.
    pub fn remembered_direct_score_ms(&self, peer: &DiscoPublicKey, now: Instant) -> Option<u64> {
        if !self.path_policy().allows_direct() {
            return None;
        }
        lock(&self.paths)
            .get(peer)
            .and_then(|pp| pp.remembered_direct_quality(now))
            .and_then(|q| q.effective_score_ms(DEFAULT_DIRECT_COST_PERMILLE, 0))
    }

    /// Whether `peer` is active and wants an outbound `PeerRelay` allocation right now (because
    /// direct UDP is unconfirmed past the cold-start grace window, direct UDP is degraded by packet
    /// loss / high RTT, `PathPolicy` prefers/requires relay, or the currently confirmed `PeerRelay`
    /// leg itself has degraded past `RELAY_RESELECT_COOLDOWN`).
    pub fn wants_relay_standby(&self, peer: &DiscoPublicKey, now: Instant) -> bool {
        if self.only_tcp_443() || !self.is_peer_active(peer, now) {
            return false;
        }
        let policy = self.path_policy();
        let (relay_usable_q, has_waking_warm, has_degraded_or_stalled_relay) = {
            let relay = lock(&self.relay_paths);
            let usable_q = relay
                .best_usable(peer, now)
                .and_then(|rp| rp.usable_quality(now));
            let waking_warm = usable_q.is_none() && relay.has_waking_warm_slot(peer, now);
            let has_stalled =
                usable_q.is_none() && !waking_warm && relay.has_degraded_or_stalled_slot(peer, now);
            (usable_q, waking_warm, has_stalled)
        };
        if let Some(rq) = relay_usable_q {
            if rq.is_relay_degraded() {
                // If a healthy non-degraded direct path already exists under Auto/DirectFirst,
                // `select_udp_leg` will already prefer Direct without needing a new relay allocation.
                if !policy.always_wants_relay_standby() {
                    let has_healthy_direct = lock(&self.paths).get(peer).is_some_and(|pp| {
                        let mtu_bh = pp.is_best_mtu_blackholed(now);
                        pp.best_quality(now).is_some_and(|dq| {
                            policy == PathPolicy::DirectFirst || (!dq.is_degraded() && !mtu_bh)
                        })
                    });
                    if has_healthy_direct {
                        return false;
                    }
                }
            } else {
                // A non-degraded relay exists, but it may not be the best available transit
                // candidate (e.g. Auto is pinned to Direct because this relay does not clear the
                // anti-flap threshold, or a healthy-but-slower relay slot was allocated before
                // a better-ranked candidate appeared). Periodically let the allocator race a
                // better-ranked candidate instead of pinning the peer to the existing relay
                // forever; `relay_driver` only offers candidates whose first-hop score improves
                // on the best active relay, so this does not churn good slots.
                let allow_upgrade_race = match policy {
                    PathPolicy::DirectFirst => false,
                    PathPolicy::RelayPreferred | PathPolicy::RelayOnly => true,
                    PathPolicy::Auto => {
                        let active_leg = lock(&self.udp_legs).active.get(peer).map(|e| e.leg);
                        match active_leg {
                            Some(ActiveUdpLeg::PeerRelay) => true,
                            Some(ActiveUdpLeg::Direct) => {
                                lock(&self.paths).get(peer).is_some_and(|pp| {
                                    pp.is_best_mtu_blackholed(now)
                                        || pp.best_quality(now).is_some_and(|dq| dq.is_degraded())
                                })
                            }
                            None => true,
                        }
                    }
                };
                if !allow_upgrade_race {
                    return false;
                }
            }
            let in_reselect_cooldown = lock(&self.relay_alloc)
                .attempts_by_target
                .get(peer)
                .is_some_and(|w| {
                    now.saturating_duration_since(w.window_start) < RELAY_RESELECT_COOLDOWN
                });
            return !in_reselect_cooldown;
        }

        // While a non-degraded warm VNI has a 1-RTT post-expiry wake probe in flight within its
        // RTT-adaptive `warm_wake_grace` (400..1200ms), suppress DERP `0x08` allocation churn.
        if has_waking_warm {
            return false;
        }
        if policy.always_wants_relay_standby() {
            return true;
        }
        let (direct_q, direct_mtu_bh, has_cands, active_dur, remembered_q, remembered_mtu_bh) = {
            let paths = lock(&self.paths);
            match paths.get(peer) {
                Some(pp) => (
                    pp.best_quality(now),
                    pp.is_best_mtu_blackholed(now),
                    pp.has_candidates(),
                    pp.active_duration(now),
                    pp.remembered_direct_quality(now),
                    pp.remembered_direct_mtu_blackholed(now),
                ),
                None => (None, false, false, None, None, false),
            }
        };
        let direct_wants_relay = match direct_q {
            Some(q) => policy == PathPolicy::Auto && (q.is_degraded() || direct_mtu_bh),
            None => {
                let remembered_degraded = policy == PathPolicy::Auto
                    && (direct_mtu_bh
                        || remembered_mtu_bh
                        || remembered_q.is_some_and(|q| q.is_degraded()));
                let remembered_relay_won = policy == PathPolicy::Auto
                    && self.peek_remembered_udp_leg(peer, now) == Some(ActiveUdpLeg::PeerRelay);
                let skip_cold_start_grace = remembered_degraded || remembered_relay_won;
                !(has_cands
                    && !skip_cold_start_grace
                    && active_dur.is_some_and(|d| d < COLD_START_DIRECT_GRACE))
            }
        };
        if !direct_wants_relay {
            return false;
        }
        // A stalled/degraded slot that is no longer usable does not appear in
        // `best_usable`, so without this gate it would re-qualify on every round
        // (and every 5s allocation window) and churn DERP/session state. Keep
        // the same reselection cooldown for that recovery path, but only after
        // direct policy/cold-start checks have decided a relay is wanted.
        if has_degraded_or_stalled_relay {
            let in_reselect_cooldown = lock(&self.relay_alloc)
                .attempts_by_target
                .get(peer)
                .is_some_and(|w| {
                    now.saturating_duration_since(w.window_start) < RELAY_RESELECT_COOLDOWN
                });
            return !in_reselect_cooldown;
        }
        true
    }

    /// Whether `target_disco` has already saturated `MAX_RELAY_SLOTS_PER_PEER` (`2`) allocation
    /// attempts inside the active `RELAY_ALLOC_COOLDOWN` (`5s`) window.
    pub(crate) fn is_relay_alloc_cooldown_full(
        &self,
        target_disco: &DiscoPublicKey,
        now: Instant,
    ) -> bool {
        lock(&self.relay_alloc)
            .attempts_by_target
            .get(target_disco)
            .is_some_and(|w| {
                now.saturating_duration_since(w.window_start) < RELAY_ALLOC_COOLDOWN
                    && w.servers.len() >= MAX_RELAY_SLOTS_PER_PEER
            })
    }

    /// Classify relay servers currently holding a slot for `target_peer`:
    /// `(healthy_or_inflight_servers, degraded_or_stalled_servers)`.
    pub fn relay_server_health_for_target(
        &self,
        target_peer: &DiscoPublicKey,
        now: Instant,
    ) -> (Vec<DiscoPublicKey>, Vec<DiscoPublicKey>) {
        if self.only_tcp_443() {
            return (Vec::new(), Vec::new());
        }
        lock(&self.relay_paths).server_health_for_peer(target_peer, now)
    }

    #[cfg(test)]
    pub(crate) fn relay_alloc_window_start_for_test(
        &self,
        peer: &DiscoPublicKey,
    ) -> Option<Instant> {
        lock(&self.relay_alloc)
            .attempts_by_target
            .get(peer)
            .map(|w| w.window_start)
    }

    /// Relay servers currently holding a live (`usable(now).is_some()`) slot for `target_peer`.
    pub fn relay_usable_servers_for_target(
        &self,
        target_peer: &DiscoPublicKey,
        now: Instant,
    ) -> Vec<DiscoPublicKey> {
        if self.only_tcp_443() {
            return Vec::new();
        }
        lock(&self.relay_paths).usable_servers_for_peer(target_peer, now)
    }

    /// Mint and seal an `AllocateUDPRelayEndpointRequest` (`0x08`) to `relay_server_disco` over
    /// DERP for `[our_disco, target_peer_disco]`, recording the pending allocation so the matching
    /// `0x09` response triggers our 3-way bind handshake and queues a `CallMeMaybeVia` (`0x07`) to
    /// `target_peer_node`.
    ///
    /// Permits up to `MAX_RELAY_SLOTS_PER_PEER` (`2`) *distinct* `relay_server_disco`s per
    /// `target_peer_disco` within a single `RELAY_ALLOC_COOLDOWN` (`5s`) window so Top-2
    /// candidate relay servers can race end-to-end in parallel.
    pub fn prepare_relay_alloc_request(
        &self,
        relay_server_disco: DiscoPublicKey,
        target_peer_disco: DiscoPublicKey,
        target_peer_node: NodePublicKey,
        target_peer_region: Option<u32>,
    ) -> Result<Option<Vec<u8>>, Error> {
        if self.only_tcp_443() {
            return Ok(None);
        }
        let our_pub = self.our_disco_pub;
        if !self.is_valid_peer_disco_key(&target_peer_disco)
            || !self.is_valid_peer_disco_key(&relay_server_disco)
        {
            return Ok(None);
        }
        let now = Self::clock_now();
        let mut st = lock(&self.relay_alloc);
        if self.only_tcp_443() {
            return Ok(None);
        }
        st.prune(now);
        if st.pending_by_gen.len() >= MAX_PENDING_RELAY_ALLOCS {
            return Ok(None);
        }
        // Enforce per-target cooldown BEFORE CSPRNG generation and X25519/NaCl sealing so
        // cooldown-rejected calls perform zero crypto or allocation work.
        let in_alloc_cooldown = st.attempts_by_target.get(&target_peer_disco).is_some_and(|w| {
            now.saturating_duration_since(w.window_start) < RELAY_ALLOC_COOLDOWN
                && (w.servers.len() >= MAX_RELAY_SLOTS_PER_PEER
                    || w.servers.contains(&relay_server_disco))
        });
        if in_alloc_cooldown {
            return Ok(None);
        }
        let generation = {
            let mut rng = rand::rng();
            loop {
                let g = rng.next_u32();
                if g != 0 && !st.pending_by_gen.contains_key(&g) {
                    break g;
                }
            }
        };
        // Seal before mutating pending/attempt bookkeeping: a local seal failure must not consume
        // a pending slot or the per-target cooldown window.
        let frame = disco::seal_allocate_relay_request(
            &self.our_disco,
            &relay_server_disco,
            [our_pub, target_peer_disco],
            generation,
        )?;
        match st.attempts_by_target.get_mut(&target_peer_disco) {
            Some(w) if now.saturating_duration_since(w.window_start) < RELAY_ALLOC_COOLDOWN => {
                w.servers.push(relay_server_disco);
            }
            _ => {
                st.attempts_by_target.insert(
                    target_peer_disco,
                    TargetAllocWindow {
                        window_start: now,
                        servers: vec![relay_server_disco],
                    },
                );
            }
        }
        st.pending_by_gen.insert(
            generation,
            PendingRelayAlloc {
                relay_server_disco,
                target_peer_disco,
                target_peer_node,
                target_peer_region,
                sent_at: now,
            },
        );
        Ok(Some(frame))
    }

    /// Handle an inbound `AllocateUDPRelayEndpointRequest` (`0x08`) arriving over DERP when this
    /// node runs a [`UdpRelayServer`].
    pub(super) fn handle_allocate_relay_request(
        &self,
        sender: DiscoPublicKey,
        client_disco: [DiscoPublicKey; 2],
        generation: u32,
        src: DerpSource,
        rx_nonce: [u8; 24],
    ) -> RelayedDisco {
        if self.only_tcp_443() || generation == 0 {
            return RelayedDisco::Consumed;
        }
        // Relay capability first (it does not emit into the observer stream), then the
        // replay/rate gates, then the disco binding, which EMITS `DiscoKeyObserved` (`Dual
        // 2B-1`), and only then the commit: a binding-rejected delivery must never poison the
        // nonce replay state for a later legitimate one.
        if !self.derp_sender_is_relay_capable(&src.node_key) {
            return RelayedDisco::Consumed;
        }
        let path_owner = lock(&self.paths)
            .inactive_owner_key(&sender)
            .unwrap_or(sender);
        if self.has_seen_derp_disco_nonce(sender, rx_nonce) {
            return RelayedDisco::Consumed;
        }
        if !self.call_me_maybe_sender_allowed(&sender, &src.node_key) {
            return RelayedDisco::Consumed;
        }
        let [a, b] = client_disco;
        if a == b
            || (a != sender && b != sender)
            || ts_keys::x25519_keys_share_cofactor(&a.to_bytes(), &b.to_bytes())
        {
            return RelayedDisco::Consumed;
        }
        let other = if a == sender { b } else { a };
        let Some(srv) = self.relay_server() else {
            return RelayedDisco::Consumed;
        };
        let authorized = self
            .relay_alloc_authorizer
            .as_ref()
            .is_some_and(|auth| auth(&src.node_key, &client_disco));
        if !authorized {
            tracing::debug!(
                requester = %src.node_key,
                "refusing udp relay endpoint allocation: requester lacks tailscale.com/cap/relay grant"
            );
            return RelayedDisco::Consumed;
        }
        if !self.disco_key_is_known_member(&other) {
            return RelayedDisco::Consumed;
        }
        if !self.allow_derp_peer_signal(path_owner, 3) {
            return RelayedDisco::Consumed;
        }
        if self.record_derp_disco_nonce(sender, rx_nonce) {
            return RelayedDisco::Consumed;
        }
        let Some(endpoint) = srv.allocate_endpoint(client_disco) else {
            return RelayedDisco::Consumed;
        };
        match disco::seal_allocate_relay_response(&self.our_disco, &sender, generation, &endpoint) {
            Ok(frame) => RelayedDisco::Reply {
                to: src.node_key,
                frame,
            },
            Err(e) => {
                tracing::debug!(error = %e, "sealing allocate-udp-relay-endpoint response failed");
                RelayedDisco::Consumed
            }
        }
    }

    /// Handle an inbound `AllocateUDPRelayEndpointResponse` (`0x09`) arriving over DERP for a
    /// pending allocation request we initiated.
    pub(super) async fn handle_allocate_relay_response(
        &self,
        sender: DiscoPublicKey,
        generation: u32,
        endpoint: RelayServerEndpoint,
        src: DerpSource,
        rx_nonce: [u8; 24],
    ) {
        if self.only_tcp_443() || generation == 0 {
            return;
        }
        // Relay capability first (it does not emit into the observer stream), then the
        // replay/rate gates, then the binding, and only then the commit: a binding-rejected
        // delivery must never poison the nonce replay state for a later legitimate one (`Dual
        // 2B-1`, and the `0x09` rate-limit fix below).
        if !self.derp_sender_is_relay_capable(&src.node_key) {
            return;
        }
        if self.has_seen_derp_disco_nonce(sender, rx_nonce) {
            return;
        }
        // Charge the SENDER's owner, not the allocation target's: a malicious third peer must be
        // able to burn only its own bucket, never starve the target's 0x09 allowance with
        // malformed responses (`Dual 2B` 0x09 rate-limit).
        let sender_owner = lock(&self.paths)
            .inactive_owner_key(&sender)
            .unwrap_or(sender);
        if !self.allow_derp_peer_signal(sender_owner, 2) {
            return;
        }
        let our_pub = self.our_disco_pub;
        let now = Self::clock_now();
        let pending_target = {
            let mut st = lock(&self.relay_alloc);
            st.prune(now);
            let Some(peeked) = st.pending_by_gen.get(&generation) else {
                tracing::trace!(
                    %sender,
                    generation,
                    "dropping unsolicited or expired AllocateUDPRelayEndpointResponse"
                );
                return;
            };
            // Validate sender identity and `[our_pub, target_peer_disco]` pair BEFORE committing
            // the nonce or popping the pending allocation so a malicious third peer cannot cancel
            // in-flight allocations by guessing `generation` (`[H-03]`).
            if peeked.relay_server_disco != sender || endpoint.server_disco != sender {
                tracing::debug!(
                    %sender,
                    expected = %peeked.relay_server_disco,
                    "dropping AllocateUDPRelayEndpointResponse: server disco key mismatch"
                );
                return;
            }
            if !endpoint.is_for_pair(&our_pub, &peeked.target_peer_disco) {
                tracing::debug!(
                    %sender,
                    "dropping AllocateUDPRelayEndpointResponse: client_disco pair mismatch"
                );
                return;
            }
            peeked.target_peer_disco
        };
        if !self.call_me_maybe_sender_allowed(&sender, &src.node_key) {
            return;
        }
        // Charge and validate the allocation target BEFORE consuming the nonce or popping the
        // pending allocation: a target at its rate limit must not burn this sender's nonce.
        let path_owner = lock(&self.paths)
            .inactive_owner_key(&pending_target)
            .unwrap_or(pending_target);
        if !self.allow_derp_peer_signal(path_owner, 2) {
            return;
        }
        if !self.disco_key_is_known_member(&pending_target) {
            return;
        }
        if self.record_derp_disco_nonce(sender, rx_nonce) {
            return;
        }
        // All gates passed: pop the pending allocation. (No awaits between validation and pop.)
        let pending = lock(&self.relay_alloc).pending_by_gen.remove(&generation);
        let Some(pending) = pending else {
            return;
        };

        // Start our own 3-way Geneve bind handshake against the allocated relay endpoint first;
        // if local slot admission / tie-break rejected this endpoint, do not announce a phantom
        // `CallMeMaybeVia` to the remote peer (`[M-14]`).
        if !self
            .start_relay_handshake(path_owner, pending.target_peer_disco, endpoint.clone(), true)
            .await
        {
            return;
        }

        // Sanitize advertised relay addresses before sealing `CallMeMaybeVia` (0x07) to the remote
        // peer so disallowed local/private addresses are never forwarded.
        let sanitized_addrs: Vec<SocketAddr> = endpoint
            .addr_ports
            .iter()
            .copied()
            .filter(|addr| self.relay_addr_allowed(addr))
            .collect();
        if sanitized_addrs.is_empty() {
            return;
        }
        let sanitized_endpoint = RelayServerEndpoint {
            addr_ports: sanitized_addrs,
            ..endpoint
        };
        let Ok(frame) = disco::seal_call_me_maybe_via(
            &self.our_disco,
            &pending.target_peer_disco,
            &sanitized_endpoint,
        ) else {
            return;
        };
        {
            let mut st = lock(&self.relay_alloc);
            if self.only_tcp_443() {
                return;
            }
            if st.ready_via.len() >= MAX_READY_VIA_ANNOUNCEMENTS {
                st.ready_via.pop_front();
            }
            st.ready_via.push_back(ViaAnnouncement {
                target_peer_disco: pending.target_peer_disco,
                target_node: pending.target_peer_node,
                target_region: pending.target_peer_region,
                frame,
                attempts: 0,
            });
        }
        self.via_ready_notify.notify_one();
    }

    /// Notifier signalled whenever a fresh [`ViaAnnouncement`] is queued for DERP transmission.
    pub fn via_ready_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.via_ready_notify)
    }

    /// Drain all queued [`ViaAnnouncement`]s produced by completed relay allocations.
    pub fn drain_via_announcements(&self) -> Vec<ViaAnnouncement> {
        if self.only_tcp_443() {
            return Vec::new();
        }
        let mut st = lock(&self.relay_alloc);
        st.ready_via.drain(..).collect()
    }

    /// Put `CallMeMaybeVia` announcements back after a transient DERP send failure.
    ///
    /// `flush_via_announcements` drains the ready queue before sending; if the peer's DERP
    /// region is not established yet or its per-region queue is full, dropping the frame
    /// permanently leaves the peer unaware of our relay endpoint until a fresh allocation
    /// succeeds. Re-queueing lets the allocator's next tick retry without busy-looping.
    pub fn requeue_via_announcements(&self, vias: Vec<ViaAnnouncement>) {
        if self.only_tcp_443() || vias.is_empty() {
            return;
        }
        let mut st = lock(&self.relay_alloc);
        for mut via in vias {
            via.attempts = via.attempts.saturating_add(1);
            if via.attempts > 8 {
                tracing::debug!(
                    target = %via.target_node,
                    "dropping CallMeMaybeVia announcement after retry limit"
                );
                continue;
            }
            // Never evict freshly queued announcements for old failed ones; drop the retry if the
            // bounded queue is already full.
            if st.ready_via.len() < MAX_READY_VIA_ANNOUNCEMENTS {
                st.ready_via.push_back(via);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn inject_direct_sample_for_test(
        &self,
        peer: DiscoPublicKey,
        addr: SocketAddr,
        rtt: Duration,
        losses: usize,
    ) {
        let now = Instant::now();
        let mut paths = lock(&self.paths);
        let pp = paths.entry_or_insert_with(peer, PeerPaths::default);
        drop(pp.add_learned_candidates_at(std::iter::once(addr), now));
        let tx = disco::random_tx_id();
        pp.note_ping_sent(tx, addr, now);
        pp.note_pong_from(tx, addr, now + rtt, peer);
        for _ in 0..losses {
            pp.note_candidate_loss(addr);
        }
    }
}
