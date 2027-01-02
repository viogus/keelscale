//! TUN transport-mode actor: rides the same dataplane overlay seam as [`NetstackActor`], but
//! moves application packets between the dataplane and a real kernel TUN interface instead of a
//! userspace smoltcp netstack.
//!
//! In TUN mode there is no userspace application *transport* netstack: application packets flow
//! `OS-TUN <-> dataplane <-> overlay`. There IS, however, an in-datapath MagicDNS responder: the UP
//! pump peels off UDP queries destined to the MagicDNS service IP `100.100.100.100:53`, answers them
//! in-process via the shared [`magic_dns::decide`](crate::magic_dns::decide) responder, and writes
//! the reply back into the TUN — mirroring Go's `handleLocalPackets`. No host loopback socket and no
//! overlay egress is used for the DNS itself (anti-leak). Other netstack-only public APIs surface
//! [`ErrorKind::UnsupportedInTunMode`](crate::ErrorKind::UnsupportedInTunMode).
//!
//! The service IP absorbs EVERYTHING, not just DNS. `100.100.100.100` is this node's own address:
//! no peer owns it, and nothing outside this host may ever see a packet addressed to it. So the UP
//! pump consumes every quad-100 packet whatever its IP protocol or port ([`classify_service_ip`]) —
//! UDP/53 goes to the responder, TCP/53 goes to the service netstack that terminates DNS over TCP
//! ([`spawn_dns_tcp_service`]), any other TCP port is answered with a RST, everything else is
//! dropped — and none of them reach the overlay. Mirrors Go `wgengine/netstack`'s
//! `handleLocalPackets`, which absorbs the service IP unconditionally "so such traffic never reaches
//! the conntrack / peer-routing layers", plus `acceptTCP`'s split between the `hittingDNS` handler
//! for port 53 and the `r.Complete(true)` RST for a quad-100 port the node does not serve.

use core::num::NonZeroU16;
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
};

use netstack::{CreateSocket, HasChannel, netcore::NetstackControl};
use tokio::{sync::watch, task::JoinSet};
// The tailnet's CGNAT range `100.64.0.0/10` (Go `tsaddr.CGNATRange`). Every node address control
// hands out comes from it, so the host route set carries one `/32` out of this range per peer —
// and `collapse_cgnat_routes` folds them back into this one prefix once there are too many. Taken
// from `ts_host_net` rather than spelled again here: the same range is what
// `ts_host_net::has_cgnat_interface` scans the host's OTHER interfaces for, and a second copy of
// the literal is a second thing to keep in step.
use ts_host_net::CGNAT_RANGE;
use ts_transport::{
    OverlayTransport,
    tun::{AsyncTunTransport, Config as TunDeviceConfig},
};

use crate::{
    Error,
    actor::{Actor, ActorRef, Context, Message},
    dataplane::{OverlayFromDataplane, OverlayToDataplane},
    env::Env,
    forwarder_actor::LazyForwarderChannel,
    magic_dns::{
        ClientTransport, Decision, DnsView, TcpRetry, TunForwardPlan,
        check_response_size_and_set_tc, decide_for_tun, forward_query_tun, tun_forward_plan,
    },
    peer_tracker::PeerState,
};

/// The MagicDNS service IP. Mirrors `magic_dns::MAGIC_DNS_IP` (kept private to that module). In TUN
/// mode the host routes queries to this address into the TUN (see [`host_routes_from_node`]) where
/// the UP pump intercepts them.
const MAGIC_DNS_IP: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
/// The DNS service port.
const MAGIC_DNS_PORT: u16 = 53;
/// How many peer `/32`s out of [`CGNAT_RANGE`] the host route set carries before they are collapsed
/// into the single `100.64.0.0/10`. Go `net/routemanager`'s `cgnatThreshold`, same value: below it
/// a per-peer route table is both small enough to program and more precise, above it a host FIB
/// with one entry per peer stops scaling. This ceiling always applies; the one thing that moves it
/// is [`should_use_one_cgnat_route`]'s answer, and only down to `1` ([`cgnat_threshold`]).
#[cfg_attr(target_os = "linux", allow(dead_code))]
const CGNAT_THRESHOLD: usize = 10_000;

/// TTL for a synthesized IPv4 packet written back into the TUN (a MagicDNS reply, or the RST that
/// answers an unserved quad-100 TCP port). The packet is consumed by the local host one hop away
/// (the TUN endpoint), so the exact value is immaterial; 64 is the conventional default.
const SERVICE_IP_REPLY_TTL: u8 = 64;

/// The TUN transport-mode actor.
///
/// Lazily creates the TUN device on the first [`ts_control::StateUpdate`] that carries a self-node
/// (the device prefix is the runtime-assigned tailnet `/32`, unknown before then). Once created,
/// two pump tasks held in the [`JoinSet`] move packets up to and down from the dataplane; they die
/// with the actor.
pub struct TunActor {
    /// Aborts the Linux RTNETLINK tamper watcher FIRST on drop so graceful `HostGuard::drop`
    /// teardown (`RTM_DELRULE` / `RTM_DELROUTE`) and TUN fd closure never wake the watcher.
    #[cfg(target_os = "linux")]
    tamper_guard: Option<TamperWatcherGuard>,

    /// Pre-StateUpdate fail-closed Linux exit-node RPDB guard installed eagerly in `on_start`
    /// whenever an exit node is configured (`[M-20]`), transferred seamlessly into `host_guard`
    /// when the first `StateUpdate` builds the TUN device.
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    pre_tun_exit_guard: Option<HostGuard>,

    /// Reverses host DNS + route programming SECOND on drop (while the TUN device in `_joinset`
    /// is still open), reverting OS split-DNS before removing `100.100.100.100/32` and RPDB rules.
    host_guard: Option<HostGuard>,

    /// Active `peerapi::serve_host` listener `(bind_ip, abort_handle)`, rebound if `self_v4` rotates.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    peerapi_task: Option<(Ipv4Addr, tokio::task::AbortHandle)>,

    /// Tasks pumping packets between the device and the dataplane. Dropped AFTER `host_guard` so
    /// the device handle they hold closes only after OS split-DNS and host routes are torn down.
    _joinset: JoinSet<()>,

    /// The runtime [`Env`], retained so the StateUpdate handler can resolve the configured exit
    /// node against the live peer set when rebuilding the MagicDNS [`DnsView`] (populating
    /// `exit_doh` for recursive / exit-node-DoH forwarding). See [`build_dns_view`].
    env: Env,

    /// The control-supplied TUN knobs (name/MTU), used to build the device on the first
    /// StateUpdate. The tailnet prefix is supplied at that point from the self-node.
    tun_config: ts_control::TunConfig,

    /// `Some` until the device is created on the first StateUpdate; `.take()`n into the up-pump
    /// task at that point so the device is built exactly once.
    overlay_to_dataplane: Option<OverlayToDataplane>,

    /// `Some` until the device is created on the first StateUpdate; `.take()`n into the down-pump
    /// task at that point so the device is built exactly once.
    overlay_from_dataplane: Option<OverlayFromDataplane>,

    /// Last successfully programmed `HostDns`, cached so peer-only `PeerState` updates skip
    /// redundant `resolvectl` / `scutil` invocations when the effective DNS config is unchanged.
    last_host_dns: Option<ts_host_net::HostDns>,

    /// Set whenever OS split-DNS may point at `100.100.100.100` and cleared only after an empty
    /// `apply_dns` (`resolvectl revert` / `scutil` teardown) succeeds, keeping `100.100.100.100/32`
    /// steered into the TUN (fail-closed absorb) until OS DNS is confirmed reverted.
    dns_may_point_at_quad100: bool,

    /// The latest peer database, fed from the [`PeerState`] subscription. Retained so the host-FIB
    /// peer-route fold ([`host_routes_from_node`]) can be recomputed on every peer change (the fix
    /// for the consumer-blocking bug: without the peer fold the OS had no route to any peer). `None`
    /// until the first [`PeerState`].
    peers: Option<Arc<crate::peer_tracker::PeerDb>>,

    /// The self node from the most recent control `StateUpdate` that carried one. Stored once the
    /// device is built so the [`PeerState`] re-apply path can rebuild the host route set (self fold
    /// + peer fold) without a fresh `StateUpdate`. `None` until the device is built.
    self_node: Option<Arc<ts_control::Node>>,

    /// Stored so re-apply paths rebuild routes under the SAME `if_name` the device was built with.
    /// `None` until the device is built.
    if_name: Option<String>,

    /// The latest MagicDNS view, shared with the UP pump's in-datapath responder. Built here from
    /// the same control `StateUpdate` / peer `PeerState` the actor already subscribes to, mirroring
    /// [`MagicDnsActor`](crate::magic_dns)'s view construction. The UP task holds the receiver and
    /// reads it fresh for every intercepted query; `exit_doh` is populated from the active exit
    /// peer (see [`build_dns_view`]) so recursive / exit-node-DoH forwarding works in TUN mode.
    dns_view: watch::Sender<Arc<DnsView>>,

    /// Lazy handle to the forwarder overlay channel, started on demand only when a recursive /
    /// split-DNS / DoH query, DNS-over-TCP connection, or `peerapi` listener actually needs it.
    channel: LazyForwarderChannel,
    /// Dynamic ingress packet filter shared with peerAPI host listener in TUN mode.
    live_filter_rx: crate::packetfilter::LiveFilterRx,
    /// Currently active host TUN IPv4 address(es) shared with `up_pump` so in-datapath MagicDNS
    /// source validation tracks live Linux `self_v4` rotations (including dual-address windows
    /// when `addr_del_v4` is pending retry) without dropping host DNS queries.
    applied_self_v4: Option<watch::Sender<Vec<Ipv4Addr>>>,
    /// Currently active self v6 for the PeerAPI datapath, kept in sync on every node-carrying
    /// StateUpdate and device build so the filter tracks live self-v6 rotations instead of a
    /// one-shot snapshot ([3A-5], [3B-6]).
    applied_self_v6: watch::Sender<Option<Ipv6Addr>>,
    /// Serializes `peerapi::serve_host` socket binds so an aborted predecessor task always drops
    /// its `TcpListener` before a rapid `A -> B -> A` rebind calls `TcpListener::bind`.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    peerapi_bind_lock: Arc<tokio::sync::Mutex<()>>,
    /// Reports fatal TUN bring-up or host-route programming errors to `Runtime::tun_error()` and `Status::health`.
    tun_error_tx: watch::Sender<Option<String>>,
    /// Reports non-fatal host split-DNS deferral warnings to `Status::health` without aborting startup.
    tun_dns_warning_tx: watch::Sender<Option<String>>,
    /// Reports whether TUN host DNS is currently handled (either actively owned by an OS split-DNS
    /// backend such as `systemd-resolved`, OpenWrt `dnsmasq`, macOS `scutil`, or FreeBSD
    /// `openresolv`, or cleanly disabled) vs. deferred (`Some(false)`) to `/etc/resolv.conf`.
    tun_dns_handled_tx: watch::Sender<Option<bool>>,
    /// Publishes the active kernel TUN queue count (`1..=MAX_TUN_QUEUES`, or `0` before bring-up).
    tun_queues_tx: watch::Sender<usize>,
    /// Optional standby pre-TUN exit kill-switch routes to preserve in-place on `HostGuard::drop`
    /// during live daemon rebuilds / failed-startup rollbacks (`[H-04]`).
    preserve_standby: StandbyExitPreserveCell,
}

/// Shared cell allowing the daemon to downgrade `HostGuard` in-place to standby exit kill-switch
/// rules (and optional FreeBSD `keelstandby0` `openresolv` pin) on shutdown instead of opening a
/// transient leak window (`[H-15]`).
pub type StandbyExitPreserveCell = Arc<std::sync::Mutex<Option<(ts_host_net::HostRoutes, bool)>>>;

#[cfg(target_os = "linux")]
struct TamperWatcherGuard(tokio::task::AbortHandle);

#[cfg(target_os = "linux")]
impl Drop for TamperWatcherGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// RAII wrapper that reverses host route/DNS programming when the actor dies. Held in
/// [`TunActor::host_guard`] alongside the device pump tasks in `_joinset`, so when the actor is
/// dropped the interface is torn down and its host-FIB/resolver state is reversed together.
struct HostGuard(
    Option<Box<dyn ts_host_net::HostNet>>,
    #[cfg_attr(not(any(target_os = "linux", target_os = "freebsd")), allow(dead_code))]
    StandbyExitPreserveCell,
);

impl HostGuard {
    fn new(host: Box<dyn ts_host_net::HostNet>, preserve: StandbyExitPreserveCell) -> Self {
        Self(Some(host), preserve)
    }

    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    fn take_without_teardown(mut self) -> Option<Box<dyn ts_host_net::HostNet>> {
        self.0.take()
    }

    fn apply_routes(
        &mut self,
        routes: &ts_host_net::HostRoutes,
    ) -> Result<(), ts_host_net::HostNetError> {
        match self.0.as_mut() {
            Some(h) => h.apply_routes(routes),
            None => Err(ts_host_net::HostNetError::Route(
                "host guard already taken".to_owned(),
            )),
        }
    }

    fn apply_dns(&mut self, dns: &ts_host_net::HostDns) -> Result<(), ts_host_net::HostNetError> {
        match self.0.as_mut() {
            Some(h) => h.apply_dns(dns),
            None => Err(ts_host_net::HostNetError::Dns(
                "host guard already taken".to_owned(),
            )),
        }
    }

    fn active_self_v4s(&self) -> Vec<Ipv4Addr> {
        self.0
            .as_ref()
            .map_or_else(Vec::new, |h| h.active_self_v4s())
    }

    fn dns_backend_active(&self) -> bool {
        self.0.as_ref().is_some_and(|h| h.dns_backend_active())
    }
}

impl Drop for HostGuard {
    fn drop(&mut self) {
        if let Some(mut host) = self.0.take() {
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            if let Some((standby_routes, preserve_dns)) = self
                .1
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
            {
                #[cfg(target_os = "freebsd")]
                if preserve_dns && ts_host_net::freebsd_resolvconf_available() {
                    drop(host.apply_dns(&ts_host_net::HostDns {
                        if_name: "keelstandby0".to_owned(),
                        nameservers: vec![Ipv4Addr::new(100, 100, 100, 100)],
                        exit_global_dns: true,
                        ..Default::default()
                    }));
                } else {
                    drop(host.apply_dns(&ts_host_net::HostDns {
                        if_name: standby_routes.if_name.clone(),
                        ..Default::default()
                    }));
                }
                #[cfg(not(target_os = "freebsd"))]
                {
                    let _ = preserve_dns;
                    drop(host.apply_dns(&ts_host_net::HostDns {
                        if_name: standby_routes.if_name.clone(),
                        ..Default::default()
                    }));
                }
                if let Err(err) = host.install_pre_tun_exit_killswitch(&standby_routes) {
                    tracing::error!(
                        error = %err,
                        "HostGuard drop failed to downgrade to standby exit kill-switch; preserving existing rules/blackholes instead of tearing down"
                    );
                }
                return;
            }
            host.teardown();
        }
    }
}

const DEFAULT_TUN_MTU: NonZeroU16 = match NonZeroU16::new(1280) {
    Some(v) => v,
    None => unreachable!(),
};
const TAILSCALE_ULA_V6: ipnet::Ipv6Net = ipnet::Ipv6Net::new_assert(
    std::net::Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0),
    48,
);

/// Build the device config from the control-supplied [`ts_control::TunConfig`] plus the
/// runtime-assigned tailnet `/32` prefix. Mirrors [`env::exit_proxy_to_forwarder`](crate::env)
/// (conversion at the `ts_runtime` boundary).
///
/// Defaults: name `"tailscale0"`, MTU `1280` (Tailscale's overlay MTU). `mtu` is `Option<u16>`;
/// `0` is invalid so `and_then(NonZeroU16::new)` rejects a stray `0` and falls back to `1280`.
pub(crate) fn tun_config_from_control(
    cfg: &ts_control::TunConfig,
    prefix: ipnet::Ipv4Net,
) -> TunDeviceConfig {
    TunDeviceConfig {
        name: cfg.name.clone().unwrap_or_else(|| "keel0".to_owned()),
        mtu: cfg.mtu.and_then(NonZeroU16::new).unwrap_or(DEFAULT_TUN_MTU),
        prefix: ipnet::IpNet::V4(prefix),
        prefix_v6: None,
    }
}

/// Whether this node's host route set should prefer the single `100.64.0.0/10` over one `/32` per
/// peer, i.e. collapse as soon as there is more than one peer route ([`cgnat_threshold`]).
///
/// Ports Go `ipn/ipnlocal`'s `shouldUseOneCGNATRoute`, whose result becomes the route manager's
/// `TailnetConfig.OneCGNAT` — a plain `bool`, not the `opt.Bool` the knob is stored in. The
/// tri-state is collapsed to a bool HERE, which is the whole reason an explicit `false` cannot
/// disable the peer-count ceiling downstream: see [`cgnat_threshold`].
///
/// The order of the three branches is Go's, and each one matters:
///
/// 1. An explicit attribute ([`ts_control::Node::one_cgnat`]) is **terminal** in both directions —
///    `one-cgnat?v=true` returns `true` and `one-cgnat?v=false` returns `false` without consulting
///    the platform. `false` means "do not use the coarse route *because I was told to*", which is
///    weaker than "never collapse".
/// 2. With control silent, macOS and Android prefer the one route, because changing the VPN route
///    set is disruptive there (Go cites tailscale/tailscale#3102 for macOS; on Android a new
///    `VpnService` configuration tears down long-lived TCP connections) — unless another interface
///    already uses the CGNAT range, where per-peer `/32`s are what keep both reachable. **A failed
///    probe returns `false`**, matching Go — not knowing is not permission.
/// 3. Everywhere else, `false`.
///
/// Go also answers `true` on plan9 during its bring-up; Rust has no plan9 target, so that branch
/// has nothing to port. The Android arm is ported though nothing reaches it yet:
/// `ts_host_net::host_net()` answers `Unsupported` on Android (its `target_os` is `android`, not
/// `linux`), so the actor fail-closes before any route set exists — the branch is inert until a
/// backend exists, and then it already matches Go.
///
/// `os` is [`std::env::consts::OS`]: Go's `version.OS()` spells the two platforms `"macOS"` and
/// `"android"`, Rust spells them `"macos"` and `"android"`. `has_cgnat_interface` is only called on
/// those two, so no other platform enumerates interfaces for this.
///
/// `false` does NOT mean "never collapse": it leaves the automatic [`CGNAT_THRESHOLD`] in force,
/// exactly as Go's plain-bool `TailnetConfig.OneCGNAT = false` does.
#[cfg_attr(target_os = "linux", allow(dead_code))]
fn should_use_one_cgnat_route(
    one_cgnat: Option<bool>,
    os: &str,
    has_cgnat_interface: impl FnOnce() -> Result<bool, ts_host_net::HostNetError>,
) -> bool {
    // Explicit enabling or disabling always takes precedence.
    if let Some(explicit) = one_cgnat {
        tracing::debug!(explicit, "should_use_one_cgnat_route: control attribute");
        return explicit;
    }
    if matches!(os, "macos" | "android") {
        match has_cgnat_interface() {
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "could not determine whether another interface uses CGNAT; \
                     keeping per-peer routes"
                );
                return false;
            }
            Ok(has) => {
                tracing::debug!(os, automatic = !has, "should_use_one_cgnat_route");
                if !has {
                    return true;
                }
            }
        }
    }
    false
}

/// The number of CGNAT peer `/32`s the host route set tolerates before collapsing them, given
/// [`should_use_one_cgnat_route`]'s answer.
///
/// Mirrors Go `net/routemanager`'s `RouteManager.cgnatThreshold`: `1` when the plain-bool
/// `TailnetConfig.OneCGNAT` is set, the `cgnatThreshold` constant otherwise. Asking for the
/// collapsed route is expressed as a threshold of one, not as a separate branch, so a single peer
/// still gets its own `/32`.
///
/// There is no third value. The peer-count ceiling is **not** something control can switch off:
/// `one-cgnat?v=false` declines the *forced* collapse and nothing more, so a node holding it still
/// folds into the `/10` once it has more than [`CGNAT_THRESHOLD`] CGNAT peer routes. That ceiling
/// is what keeps the host FIB bounded on a large tailnet, and upstream guards it from control.
#[cfg_attr(target_os = "linux", allow(dead_code))]
fn cgnat_threshold(one_cgnat_route: bool) -> usize {
    if one_cgnat_route { 1 } else { CGNAT_THRESHOLD }
}

/// The one-CGNAT decision as this actor makes it at an apply: control's tri-state attribute off the
/// SELF node, this build's platform, and the real host-interface probe scoped to our own TUN
/// `tun_if_name` (the name the kernel gave the device, which on macOS is a `utun<N>` the device
/// builder picked, not the configured name).
///
/// Both apply paths — the device build and the [`PeerState`] re-apply — go through this one
/// function, so the two cannot drift, and each of them re-decides rather than caching, like Go's
/// per-reconfig `shouldUseOneCGNATRoute` call: another interface may have taken a CGNAT address
/// since the last apply, and a stale answer would outlive the interface that justified it.
///
/// Splitting the decision ([`should_use_one_cgnat_route`]) from the wiring keeps the decision pure
/// and host-free; this is the wiring, and it is what the two callers use. The probe itself is
/// [`ts_host_net::has_cgnat_interface`] — enumerating the host's interfaces is host integration, so
/// it lives in the crate that already programs the host routing table and resolver, and there is
/// exactly one copy of Go's `HasCGNATInterface` in the tree.
fn one_cgnat_route_for(self_node: &ts_control::Node, tun_if_name: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        // Linux host routes are isolated into policy `table 5280` per-peer `/32`s and never
        // collapsed into `100.64.0.0/10` so VPC resolvers in `100.64.0.0/10` (e.g. Aliyun
        // `100.100.2.136/138`) remain reachable.
        let _ = (self_node, tun_if_name);
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        should_use_one_cgnat_route(self_node.one_cgnat(), std::env::consts::OS, || {
            ts_host_net::has_cgnat_interface(tun_if_name)
        })
    }
}

/// Whether `net` is one of the per-peer CGNAT host routes [`collapse_cgnat_routes`] may fold into
/// `100.64.0.0/10`: a `/32` inside the CGNAT range that is NOT the MagicDNS service IP.
///
/// The two exclusions are what keeps the collapse from costing connectivity, and both are
/// routed-to-self rather than routed-to-a-peer:
///
/// * the self `/32` is never in the routed set at all — `host_routes_from_node`'s `push_v4` drops
///   it, because the TUN device builder owns the on-link prefix;
/// * the MagicDNS `/32` `100.100.100.100` is inside the CGNAT range, but it is this node's own
///   service IP, is installed on the MagicDNS gate rather than on any peer, and must stay a
///   distinct entry — folding it would make the quad-100 route come and go with the peer count.
#[cfg_attr(target_os = "linux", allow(dead_code))]
fn is_collapsible_cgnat_route(net: ipnet::Ipv4Net) -> bool {
    net.prefix_len() == 32 && CGNAT_RANGE.contains(&net.addr()) && net.addr() != MAGIC_DNS_IP
}

/// Collapse the per-peer CGNAT `/32`s in `routed` into the single `100.64.0.0/10` when there are
/// more than `threshold` of them; leave the set untouched otherwise.
///
/// Mirrors Go `net/routemanager`, which keeps the OS route set as one `/32` per peer until the
/// number of distinct CGNAT routes exceeds `cgnatThreshold`, then installs the one `/10` instead.
/// The `/10` takes the position of the first `/32` it replaces, so the rest of the set keeps its
/// order and repeated applies converge on the same list.
///
/// What is NOT folded, because it is not a peer's CGNAT host route: a peer's advertised subnet
/// routes (they are not CGNAT prefixes — a CGNAT subnet route is not a thing control hands out —
/// and the `/10` would not cover them anyway), the selected exit peer's `/0`, the MagicDNS `/32`
/// and the self `/32`. See [`is_collapsible_cgnat_route`].
#[cfg_attr(target_os = "linux", allow(dead_code))]
fn collapse_cgnat_routes(routed: &mut Vec<ipnet::Ipv4Net>, threshold: usize) {
    let collapsible = routed
        .iter()
        .filter(|net| is_collapsible_cgnat_route(**net))
        .count();
    if collapsible <= threshold {
        return;
    }
    // If the `/10` is somehow already routed (a peer advertising the CGNAT range as a subnet route
    // — control does not hand that out, but the fold must not install a second copy of a prefix
    // either way), drop the `/32`s onto the existing entry instead of adding another.
    let mut installed = routed.contains(&CGNAT_RANGE);
    routed.retain_mut(|net| {
        if !is_collapsible_cgnat_route(*net) {
            return true;
        }
        if installed {
            return false;
        }
        // First foldable route: become the `/10` in place, keeping the set's order stable.
        installed = true;
        *net = CGNAT_RANGE;
        true
    });
}

/// Translate the self-node's accepted routes **and the union of every peer's AllowedIPs** into the
/// host-FIB route set to steer into the TUN (the `ts_runtime` boundary, mirroring
/// [`tun_config_from_control`]).
///
/// IPv4-only by construction: every IPv6 prefix is dropped here (both from the self node and from
/// each peer), enforcing the fork's v4-only invariant (v6 on the tailnet is gated off) without a
/// separate `enable_ipv6` flag.
///
/// PEER FOLD (the fix for the consumer-blocking bug: a TUN node reached MagicDNS but not its peers
/// because the OS had no route to any peer). Go's `tailscaled` feeds the host router
/// `Config.Routes = union of every peer's AllowedIPs`; we mirror that by extending the routed set
/// with, for every peer, `peer.routes_to_install(accept_routes, exit_id)` — the SAME Go-faithful
/// per-peer filter the netstack [`RouteUpdater`](crate::route_updater) already uses for the overlay
/// route table and the source filter. It yields the peer's own host `/32` always, advertised subnet
/// routes gated on `accept_routes`, and the peer's `/0` ONLY when that peer is the selected
/// `exit_id`. Using the same filter keeps the host FIB coupled to the overlay route table + source
/// filter (the anti-leak cryptokey-routing coupling — we do NOT hand-roll a different filter).
///
/// The host `/0` is therefore now keyed on the **selected exit peer** (per-peer, via
/// `routes_to_install`), not a standalone `exit_node_configured` bool — eliminating the former
/// self-node-`/0` asymmetry (the self node's `accepted_routes` may echo a `/0`, but only the
/// selected exit peer's `/0` belongs in the host FIB). The self node still contributes its own
/// non-`/0` accepted routes (subnet routes gated on `accept_routes`); its `/0` is never installed
/// here (only a peer's, and only the exit peer's). The Linux impl expands `/0` into the
/// split-default pair; macOS installs `/0` directly.
///
/// `accept_routes` and `exit_id` are read live by the caller (from [`Env`]) on every apply — both
/// the build path and the [`PeerState`] re-apply path — so a runtime `set_accept_routes` /
/// `set_exit_node` toggle re-steers the host FIB on the next peer republish.
///
/// CGNAT COLLAPSE (Go `net/routemanager`). One host route per peer does not scale, so the peer
/// `/32`s out of `100.64.0.0/10` are folded into that single prefix once there are more than
/// [`CGNAT_THRESHOLD`] of them. `one_cgnat_route` lowers that threshold to `1` — i.e. fold from
/// the second peer route onward ([`cgnat_threshold`]). It is the already-resolved
/// [`should_use_one_cgnat_route`] decision, which the caller computes from control's `one-cgnat`
/// attribute off the SELF node and then the platform default (the platform half enumerates host
/// interfaces, which is why it is the caller's job and not this pure function's). It arrives here
/// as a plain bool for the same reason Go's route manager takes `TailnetConfig.OneCGNAT` as one:
/// the ceiling itself is not negotiable, so there is nothing a third state could say here. The
/// fold is the last step and touches only peer CGNAT host routes: the self `/32`, the MagicDNS
/// `/32` and every advertised subnet route or exit `/0` survive it unchanged
/// ([`collapse_cgnat_routes`]).
fn is_forbidden_host_prefix(net: ipnet::IpNet) -> bool {
    ts_control::is_forbidden_non_exit_prefix(&net)
}

pub(crate) fn is_valid_self_v4_prefix(net: ipnet::Ipv4Net) -> bool {
    ts_control::is_valid_self_v4_prefix(net)
}

pub(crate) fn is_valid_self_v6_prefix(net: ipnet::Ipv6Net) -> bool {
    ts_control::is_valid_self_v6_prefix(net)
}

fn is_tailscale_ula_v6(net: ipnet::Ipv6Net) -> bool {
    let trunc = net.trunc();
    trunc.contains(&TAILSCALE_ULA_V6.network()) || TAILSCALE_ULA_V6.contains(&trunc.network())
}

fn is_safe_local_throw_v4(net: ipnet::Ipv4Net) -> bool {
    net.prefix_len() >= 8 && net.network().is_private() && net.broadcast().is_private()
}

fn is_safe_local_throw_v6(net: ipnet::Ipv6Net) -> bool {
    let net_seg = net.network().segments()[0] & 0xfe00;
    let bcast_seg = net.broadcast().segments()[0] & 0xfe00;
    net.prefix_len() >= 7 && net_seg == 0xfc00 && bcast_seg == 0xfc00 && !is_tailscale_ula_v6(net)
}

pub(crate) fn local_throw_subnets_v4(locally_advertised: &[ipnet::IpNet]) -> Vec<ipnet::Ipv4Net> {
    let mut out = Vec::new();
    for route in locally_advertised {
        let route = route.trunc();
        if is_forbidden_host_prefix(route) {
            continue;
        }
        if let ipnet::IpNet::V4(v4) = route
            && is_safe_local_throw_v4(v4)
            && !out.contains(&v4)
        {
            out.push(v4);
        }
    }
    out
}

/// Populate `local_subnets` / `local_subnets_v6` strictly from *locally configured*
/// `--advertise-routes` (`Env::advertised_routes()`), never from control-supplied
/// `SelfNode.AllowedIPs`. Only private RFC1918 IPv4 (`>= /8`) and non-Tailscale ULA IPv6
/// (`>= /7`) prefixes are admitted so `RTN_THROW` cannot bypass an exit-node kill switch.
/// Also strips equal-or-more-specific peer routes that overlap those local subnets so a peer
/// cannot hijack local `br-lan` traffic into `keel0`.
pub(crate) fn populate_local_advertised_throws(
    routes: &mut ts_host_net::HostRoutes,
    locally_advertised: &[ipnet::IpNet],
    enable_ipv6: bool,
) {
    for v4 in local_throw_subnets_v4(locally_advertised) {
        if !routes.local_subnets.contains(&v4) {
            routes.local_subnets.push(v4);
        }
    }
    if enable_ipv6 {
        for route in locally_advertised {
            let route = route.trunc();
            if is_forbidden_host_prefix(route) {
                continue;
            }
            if let ipnet::IpNet::V6(v6) = route
                && is_safe_local_throw_v6(v6)
                && !routes.local_subnets_v6.contains(&v6)
            {
                routes.local_subnets_v6.push(v6);
            }
        }
    }

    if !routes.local_subnets.is_empty() {
        routes.routed.retain(|r| {
            r.prefix_len() <= 1
                || !routes.local_subnets.iter().any(|local| {
                    local.contains(&r.network()) && r.prefix_len() >= local.prefix_len()
                })
        });
    }
    if !routes.local_subnets_v6.is_empty() {
        routes.routed_v6.retain(|r| {
            r.prefix_len() <= 1
                || !routes.local_subnets_v6.iter().any(|local| {
                    local.contains(&r.network()) && r.prefix_len() >= local.prefix_len()
                })
        });
    }
}

pub(crate) fn host_routes_from_node(
    node: &ts_control::Node,
    peers: Option<&crate::peer_tracker::PeerDb>,
    if_name: String,
    accept_routes: bool,
    exit_id: Option<&ts_control::StableNodeId>,
    magic_dns: bool,
    one_cgnat_route: bool,
) -> ts_host_net::HostRoutes {
    let self_v4 = node.tailnet_address.ipv4.trunc();

    // Push `net` into `routed` iff it is not the on-link self `/32` and is not already present
    // (dedup: a prefix advertised by multiple peers, or by both the self node and a peer, installs
    // exactly once).
    let push_v4 = |routed: &mut Vec<ipnet::Ipv4Net>, net: ipnet::Ipv4Net| {
        let net = net.trunc();
        if net != self_v4 && !routed.contains(&net) {
            routed.push(net);
        }
    };

    // Self-node fold: only our own control-assigned host addresses / service VIPs (never
    // arbitrary CGNAT `/32`s or our own advertised subnets). Local `throw` exceptions are
    // populated strictly from local `--advertise-routes` opt-in.
    let mut routed: Vec<ipnet::Ipv4Net> = Vec::new();
    for route in &node.accepted_routes {
        // IPv4-only by construction: drop every v6 prefix unconditionally.
        let ipnet::IpNet::V4(v4) = route else {
            continue;
        };
        if v4.prefix_len() <= 1 {
            continue;
        }
        if node.is_self_address(route) && !is_forbidden_host_prefix(*route) {
            push_v4(&mut routed, *v4);
        }
    }

    // Peer fold: the union of every peer's AllowedIPs, filtered by the SAME per-peer
    // `routes_to_install` the overlay route table + source filter use (anti-leak coupling). v4-only;
    // dedup via `push_v4`. The peer's `/0` (or `/1` split-default) lands ONLY when it is the
    // selected `exit_id`.
    if let Some(peers) = peers
        && !node.expired
        && !node.unsigned_peer_api_only
    {
        let vip_owners = peers.vip_owners();
        for (id, peer) in peers.peers() {
            if peer.expired || peer.unsigned_peer_api_only || !peers.is_tunnel_peer_owner(*id) {
                continue;
            }
            for route in peer.routes_to_install(accept_routes, exit_id) {
                if let ipnet::IpNet::V4(v4) = route {
                    if is_forbidden_host_prefix(*route) {
                        continue;
                    }
                    let is_host = v4.prefix_len() == 32;
                    if node.is_self_address(route)
                        || (is_host && v4.addr() == node.tailnet_address.ipv4.addr())
                    {
                        continue;
                    }
                    if !crate::route_updater::peer_route_allowed(
                        peers, vip_owners, *id, peer, *route,
                    ) {
                        continue;
                    }
                    push_v4(&mut routed, *v4);
                }
            }
        }
    }

    // Steer the MagicDNS service IP `100.100.100.100/32` into the TUN so the host's quad-100 DNS
    // queries enter the datapath where the UP pump intercepts them ([`plan_intercept`]). Added
    // unconditionally when MagicDNS is enabled — it's the device's own service IP, always
    // routed-to-self — unless control somehow advertised it as the self `/32` (it never is).
    if magic_dns {
        let magic_dns_net = ipnet::Ipv4Net::new_assert(MAGIC_DNS_IP, 32);
        push_v4(&mut routed, magic_dns_net);
    }

    // CGNAT COLLAPSE (never on Linux: policy `table 5280` keeps explicit `/32`s so VPC CGNAT
    // resolvers/metadata like `100.100.2.136` / `100.100.100.200` stay reachable on `main`).
    #[cfg(not(target_os = "linux"))]
    collapse_cgnat_routes(&mut routed, cgnat_threshold(one_cgnat_route));
    #[cfg(target_os = "linux")]
    let _ = one_cgnat_route;

    ts_host_net::HostRoutes {
        if_name,
        self_v4,
        routed,
        ..Default::default()
    }
}

/// Populate dual-stack IPv6 overlay host address (`self_v6`) and peer/subnet routes (`routed_v6`)
/// when overlay IPv6 is enabled.
pub(crate) fn populate_v6_routes(
    routes: &mut ts_host_net::HostRoutes,
    node: &ts_control::Node,
    peers: Option<&crate::peer_tracker::PeerDb>,
    accept_routes: bool,
    exit_id: Option<&ts_control::StableNodeId>,
) {
    let self_v6 = node.tailnet_address.ipv6.trunc();
    if is_valid_self_v6_prefix(self_v6) {
        routes.self_v6 = Some(self_v6);
    }

    let push_v6 = |routed_v6: &mut Vec<ipnet::Ipv6Net>, net: ipnet::Ipv6Net| {
        let net = net.trunc();
        if net != self_v6
            && (net.prefix_len() <= 1 || !net.addr().is_unspecified())
            && !routed_v6.contains(&net)
        {
            routed_v6.push(net);
        }
    };

    for route in &node.accepted_routes {
        let ipnet::IpNet::V6(v6) = route else {
            continue;
        };
        if v6.prefix_len() <= 1 {
            continue;
        }
        if node.is_self_address(route) && !is_forbidden_host_prefix(*route) {
            push_v6(&mut routes.routed_v6, *v6);
        }
    }

    if let Some(peers) = peers
        && !node.expired
        && !node.unsigned_peer_api_only
    {
        let vip_owners = peers.vip_owners();
        for (id, peer) in peers.peers() {
            if peer.expired || peer.unsigned_peer_api_only || !peers.is_tunnel_peer_owner(*id) {
                continue;
            }
            for route in peer.routes_to_install(accept_routes, exit_id) {
                if let ipnet::IpNet::V6(v6) = route {
                    if is_forbidden_host_prefix(*route) {
                        continue;
                    }
                    let is_host = v6.prefix_len() == 128;
                    if node.is_self_address(route)
                        || (is_host && v6.addr() == node.tailnet_address.ipv6.addr())
                    {
                        continue;
                    }
                    if !crate::route_updater::peer_route_allowed(
                        peers, vip_owners, *id, peer, *route,
                    ) {
                        continue;
                    }
                    push_v6(&mut routes.routed_v6, *v6);
                }
            }
        }
    }
}

/// Translate the control DNS config into the host resolver programming for the TUN (the
/// `ts_runtime` boundary, mirroring [`tun_config_from_control`]).
///
/// When MagicDNS is enabled the host resolver is pointed at the MagicDNS service IP
/// `100.100.100.100` — Go's model: the host sends queries to quad-100, the UP pump intercepts them
/// in the datapath and answers in-process via the shared responder ([`plan_intercept`]). There
/// is NO host loopback socket. When MagicDNS is disabled, `nameservers` stays empty (a documented
/// no-op in both the macOS and Linux `apply_dns` impls) so we never point the resolver at a dead
/// address — fail-closed.
///
/// `accept_dns` (`--accept-dns` / `CorpDNS`) gates this exactly like `magic_dns`: when `false` the
/// node ignores the tailnet DNS config, so the host resolver is NOT pointed at quad-100 (the
/// responder would `REFUSED` every query anyway) and no search domains are programmed — fail-closed,
/// the same empty-config behavior as MagicDNS off.
///
/// `match_domains` carries the suffixes the host resolver is **scoped** to when MagicDNS is enabled
/// **and** accepted: the tailnet search domains UNION the split-DNS route suffixes (Go
/// `dns.OSConfig.MatchDomains`, which is the search domains plus the non-global `Routes` keys). The
/// host layer scopes the MagicDNS resolver to exactly these suffixes; a suffix it lists is sent into
/// the TUN datapath, everything else stays on the host's normal resolver. The route keys are already
/// canonicalized and the global `.`/empty route is dropped at `DnsConfig` parse time, so this can
/// never re-introduce a catch-all scope.
///
/// When this set is **empty** (MagicDNS on but no search domain and no split-DNS route — a valid
/// control state), the host layer installs **no** resolver rather than a global one (matching Go
/// `manager_darwin.go`, which writes zero `/etc/resolver/*` files and never a primary resolver). See
/// the `match_domains.is_empty()` guard in `ts_host_net`'s macOS `apply_dns`.
#[cfg(test)]
pub(crate) fn host_dns_from_dns_config(
    dns: Option<&ts_control::DnsConfig>,
    if_name: String,
    accept_dns: bool,
) -> ts_host_net::HostDns {
    host_dns_from_dns_config_with_exit(dns, if_name, accept_dns, false)
}

pub(crate) fn host_dns_from_dns_config_with_exit(
    dns: Option<&ts_control::DnsConfig>,
    if_name: String,
    accept_dns: bool,
    exit_node_configured: bool,
) -> ts_host_net::HostDns {
    let exit_global_dns = accept_dns && exit_node_configured;
    let magic_dns = accept_dns && matches!(dns, Some(d) if d.magic_dns);
    let quad100_enabled = exit_global_dns || magic_dns;
    let (match_domains, route_only_domains) = if let Some(d) = dns.filter(|_| magic_dns) {
        // Search domains first, then any split-DNS route suffix not already covered, deduped while
        // preserving order (Go `MatchDomains` = SearchDomains ∪ Routes keys). The route keys are
        // canonicalized and the global `.`/empty route is filtered out at parse time, so no entry
        // here can scope the resolver globally. ALL route keys are included, incl. a negative route
        // (empty upstream list): a negative-route suffix is intentionally scoped to the MagicDNS
        // resolver, which then fail-closes it (NXDOMAIN/REFUSED) rather than leaving it on the host's
        // normal resolver — this matches Go, whose `MatchDomains` likewise carries negative-route
        // keys, and keeps such names off the host resolver. Adding a suffix only ever *narrows* what
        // the tailnet resolver answers to that suffix; it never widens host-DNS capture.
        let mut domains = d.search_domains.clone();
        let mut route_only = Vec::new();
        for suffix in d.routes.keys() {
            if !domains
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(suffix))
            {
                domains.push(suffix.clone());
                route_only.push(suffix.clone());
            }
        }
        let (domains, bad_domains) = ts_host_net::filter_valid_dns_domains(domains);
        let (route_only, bad_route_only) = ts_host_net::filter_valid_dns_domains(route_only);
        if !bad_domains.is_empty() || !bad_route_only.is_empty() {
            tracing::warn!(
                ?bad_domains,
                ?bad_route_only,
                "skipping invalid control-supplied host split-DNS domain(s)"
            );
        }
        (domains, route_only)
    } else {
        (vec![], vec![])
    };

    ts_host_net::HostDns {
        if_name,
        // Point the host resolver at the MagicDNS service IP when MagicDNS OR active exit-node
        // global DNS capture is enabled; the UP pump intercepts quad-100 in the datapath and
        // delegates/answers in-process. Empty (no-op) when disabled.
        nameservers: if quad100_enabled {
            vec![MAGIC_DNS_IP]
        } else {
            vec![]
        },
        match_domains,
        route_only_domains,
        exit_global_dns,
    }
}

#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use crate::direct::resolve_linux_queue_count;

fn configured_tun_queues() -> usize {
    #[cfg(target_os = "linux")]
    {
        let env_val = std::env::var("KEEL_TUN_QUEUES").ok();
        let avail = std::thread::available_parallelism()
            .map(core::num::NonZeroUsize::get)
            .unwrap_or(1);
        resolve_linux_queue_count(
            env_val.as_deref(),
            avail,
            ts_transport::tun::MAX_TUN_QUEUES,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        1
    }
}

mod intercept;
pub(crate) use intercept::{
    ZeroizingIter, arm_idle_trim, clamp_tcp_syn_mss_in_place, dispatch_plaintext_to_tun_lanes,
};
use intercept::*;

impl Actor for TunActor {
    type Args = (
        Env,
        ts_control::TunConfig,
        OverlayToDataplane,
        OverlayFromDataplane,
        // Lazy handle to the forwarder overlay `Channel`, started on demand when a recursive /
        // split-DNS / DoH query, DNS-over-TCP connection, or `peerapi` server needs overlay egress.
        LazyForwarderChannel,
        watch::Sender<Option<String>>,
        watch::Sender<Option<String>>,
        watch::Sender<Option<bool>>,
        watch::Sender<usize>,
        crate::packetfilter::LiveFilterRx,
        StandbyExitPreserveCell,
        watch::Receiver<Option<Arc<ts_split_route::SplitRouteRuntime>>>,
    );
    type Error = Error;

    async fn on_start(
        (
            env,
            tun_config,
            overlay_to_dataplane,
            overlay_from_dataplane,
            channel,
            tun_error_tx,
            tun_dns_warning_tx,
            tun_dns_handled_tx,
            tun_queues_tx,
            live_filter_rx,
            preserve_standby,
            mut split_route_rx,
        ): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        // We need the tailnet /32 prefix to build the device, which control only assigns at
        // runtime. Subscribe and build the device lazily on the first StateUpdate carrying a node.
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;
        // Also track peer state so the in-datapath MagicDNS responder can resolve peer names
        // authoritatively — mirrors `MagicDnsActor`'s `PeerState` subscription.
        env.subscribe::<Arc<PeerState>>(&slf).await?;
        // Re-resolve `exit_doh` and host `/0` routes whenever `RouteUpdater` switches the active
        // exit node (e.g. quality/cost failover under `ExitNodeSelector::Auto`).
        env.subscribe::<crate::route_updater::ActiveExitNode>(&slf)
            .await?;
        // Reconcile host TUN address/routes on underlay link changes (`NetmonSupervisor`) too.
        env.subscribe::<ReconcileHostNet>(&slf).await?;

        // Seed the MagicDNS view with the runtime IPv6 gate (default off) + the current accept-dns
        // value; control/peer updates clone-and-modify it (re-reading accept-dns live each time).
        // Mirrors `MagicDnsActor::on_start`. The seed is moot (no query served before the first
        // StateUpdate) but keeps the pre-update view internally consistent.
        let (dns_view, _) = watch::channel(Arc::new(DnsView {
            enable_ipv6: env.enable_ipv6,
            accept_dns: env.accept_dns(),
            serve_tailnet_when_unaccepted: true,
            host_fallback_resolvers: (*env.host_fallback_resolvers()).clone(),
            accept_routes: env.accept_routes(),
            exit_node_configured: env.exit_node().is_some(),
            local_subnets_v4: local_throw_subnets_v4(&env.advertised_routes()),
            split_route: split_route_rx.borrow().clone(),
            ..DnsView::default()
        }));

        let mut joinset = JoinSet::new();
        {
            let dns_view_tx = dns_view.clone();
            joinset.spawn(async move {
                while split_route_rx.changed().await.is_ok() {
                    let sr = split_route_rx.borrow().clone();
                    dns_view_tx.send_modify(|view| {
                        let mut next = (**view).clone();
                        next.split_route = sr.clone();
                        *view = Arc::new(next);
                    });
                }
            });
        }

        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        let pre_tun_exit_guard = if env.exit_node().is_some() {
            let mut pre_host = match ts_host_net::host_net() {
                Ok(h) => h,
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        "pre-StateUpdate Linux exit-node host-net init failed; aborting TunActor startup (fail-closed)"
                    );
                    tun_error_tx.send_replace(Some(format!(
                        "Linux exit-node pre-TUN kill-switch unavailable: {e}"
                    )));
                    return Err(Error {
                        kind: crate::ErrorKind::TunUnavailable,
                        message_ty: None,
                        target_actor: None,
                    });
                }
            };
            let mut pre_routes = ts_host_net::HostRoutes {
                if_name: tun_config
                    .name
                    .clone()
                    .unwrap_or_else(|| "keel0".to_owned()),
                exit_node_configured: true,
                exit_node_allow_lan_access: env.exit_node_allow_lan_access(),
                ..Default::default()
            };
            populate_local_advertised_throws(
                &mut pre_routes,
                &env.advertised_routes(),
                env.enable_ipv6,
            );
            if let Err(e) = pre_host.install_pre_tun_exit_killswitch(&pre_routes) {
                tracing::error!(
                    error = %e,
                    "pre-StateUpdate Linux exit-node fail-closed guard failed; aborting TunActor startup"
                );
                pre_host.teardown();
                tun_error_tx.send_replace(Some(format!(
                    "Linux exit-node pre-TUN kill-switch failed: {e}"
                )));
                return Err(Error {
                    kind: crate::ErrorKind::TunUnavailable,
                    message_ty: None,
                    target_actor: None,
                });
            }
            Some(HostGuard::new(pre_host, preserve_standby.clone()))
        } else {
            None
        };

        // Self-v6 watch shared with the PeerAPI datapath: StateUpdate and the device build path
        // keep it in sync so the filter tracks live rotations ([3A-5], [3B-6]).
        let applied_self_v6 = watch::channel(None).0;

        Ok(Self {
            _joinset: joinset,
            env,
            tun_config,
            overlay_to_dataplane: Some(overlay_to_dataplane),
            overlay_from_dataplane: Some(overlay_from_dataplane),
            #[cfg(target_os = "linux")]
            tamper_guard: None,
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            pre_tun_exit_guard,
            host_guard: None,
            last_host_dns: None,
            dns_may_point_at_quad100: false,
            peers: None,
            self_node: None,
            if_name: None,
            dns_view,
            channel,
            live_filter_rx,
            applied_self_v4: None,
            applied_self_v6,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            peerapi_task: None,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            peerapi_bind_lock: Arc::new(tokio::sync::Mutex::new(())),
            tun_error_tx,
            tun_dns_warning_tx,
            tun_dns_handled_tx,
            tun_queues_tx,
            preserve_standby,
        })
    }
}

impl Message<Arc<ts_control::StateUpdate>> for TunActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        #[cfg_attr(not(target_os = "linux"), allow(unused_variables))] ctx: &mut Context<
            Self,
            Self::Reply,
        >,
    ) {
        // Reject invalid/non-host self IPv4 prefixes BEFORE touching `dns_view`, `self_node`, or
        // `keel0`, keeping both routes and in-datapath MagicDNS fail-closed at the prior state.
        if let Some(node) = &msg.node
            && !is_valid_self_v4_prefix(node.tailnet_address.ipv4)
        {
            if msg.from_cache && node.expired && node.tailnet_address.ipv4.addr().is_unspecified() {
                let env = &self.env;
                self.dns_view.send_modify(|view| {
                    *view = Arc::new(rebuild_dns_view(env, &msg, view));
                });
                return;
            }
            let prefix = node.tailnet_address.ipv4;
            tracing::error!(
                %prefix,
                "control assigned invalid self IPv4 prefix on StateUpdate; rejecting update (fail-closed)"
            );
            self.tun_error_tx.send_replace(Some(format!(
                "control assigned invalid self IPv4 prefix: {prefix}"
            )));
            return;
        }

        // Refresh the MagicDNS view from this control update (DNS config + self node), preserving
        // the peer db and the IPv6 gate. Read by the UP pump's in-datapath responder. Done on EVERY
        // update, including ones with no node (so a DNS-config-only update still lands). The exit
        // node is re-resolved against the (preserved) peer db so `exit_doh` tracks the active exit.
        let env = &self.env;
        self.dns_view.send_modify(|view| {
            *view = Arc::new(rebuild_dns_view(env, &msg, view));
        });
        let effective_dns_cfg = self.dns_view.borrow().cfg.clone();
        let magic_dns_route = effective_dns_cfg.magic_dns
            || (self.env.accept_dns() && self.env.exit_node().is_some());

        // Before the TUN device is built we need a self-node; do not consume the overlay channels
        // on a node-less delta.
        if self.overlay_to_dataplane.is_some() && msg.node.is_none() {
            return;
        }

        // Keep the PeerAPI datapath's self v6 in sync on every node-carrying update ([3A-5],
        // [3B-6]). Only ever SET here: node-less deltas returned above, so a cleared node never
        // clears a running datapath mid-flight.
        if msg.node.is_some() {
            let v6 = msg.node.as_ref().and_then(|node| {
                let v6 = node.tailnet_address.ipv6.addr();
                (!v6.is_unspecified()).then_some(v6)
            });
            self.applied_self_v6.send_replace(v6);
        }

        // First StateUpdate with a self-node builds `keel0`; subsequent updates re-apply routes & DNS.
        if self.overlay_to_dataplane.is_none() || self.overlay_from_dataplane.is_none() {
            if msg.node.is_none() && msg.dns_config.is_none() {
                return;
            }
            if let Some(node) = &msg.node {
                // Validated at entry above.
                self.self_node = Some(Arc::new(node.clone()));
            }
            if self.self_node.is_none() {
                return;
            }
            let accept_dns = self.env.accept_dns();
            let exit_id = self.peers.as_ref().and_then(|peers| {
                let owned = peers
                    .peers()
                    .iter()
                    .filter(|(pid, p)| {
                        !p.expired && !p.unsigned_peer_api_only && peers.is_tunnel_peer_owner(**pid)
                    })
                    .map(|(_, p)| p.as_ref());
                self.env
                    .resolve_exit_node_in_tailnet(owned, peers.local_tailnet())
            });
            drop(self.apply_host_routes_and_dns(
                &effective_dns_cfg,
                accept_dns,
                exit_id.as_ref(),
                msg.dns_config.is_some(),
                false,
            ));
            return;
        }

        let Some(self_node) = &msg.node else {
            return;
        };

        // `self_node.tailnet_address.ipv4` was already validated by `is_valid_self_v4_prefix` at entry.
        let device_config =
            tun_config_from_control(&self.tun_config, self_node.tailnet_address.ipv4);

        let device =
            match AsyncTunTransport::new_with_queues(&device_config, configured_tun_queues()) {
                Ok(d) => Arc::new(d),
                Err(e) => {
                    tracing::error!(error = %e, "TUN device creation failed; no overlay data path (fail-closed)");
                    self.tun_error_tx
                        .send_replace(Some(format!("TUN device creation failed: {e}")));
                    return;
                }
            };

        let if_name = device.name();

        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        let pre_host = self
            .pre_tun_exit_guard
            .take()
            .and_then(HostGuard::take_without_teardown);
        #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
        let pre_host: Option<Box<dyn ts_host_net::HostNet>> = None;

        let mut host = match pre_host {
            Some(h) => h,
            None => match ts_host_net::host_net() {
                Ok(h) => h,
                Err(e) => {
                    tracing::error!(error = %e, "host net unsupported; TUN idle (fail-closed)");
                    self.tun_error_tx
                        .send_replace(Some(format!("host net unsupported: {e}")));
                    return;
                }
            },
        };

        // Bind the Linux RTNETLINK tamper multicast socket BEFORE `host.apply_routes` (sharing
        // `host`'s `OwnNetlinkPids` so self-originated `RTM_DEL*` notifications are ignored while
        // any external hotplug/netifd event racing initial bring-up is buffered in the kernel queue).
        #[cfg(target_os = "linux")]
        let pending_tamper_sock = match ts_host_net::HostTamperSocket::open_for_host(
            &if_name,
            host.as_ref(),
        ) {
            Ok(pair) => Some(pair),
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    %if_name,
                    "failed to open Linux host-net tamper watcher; relying on event-driven route apply"
                );
                None
            }
        };
        let accept_dns = self.env.accept_dns();

        let accept_routes = self.env.accept_routes();
        let exit_id = if self_node.expired || self_node.unsigned_peer_api_only {
            None
        } else {
            self.peers.as_ref().and_then(|peers| {
                let owned = peers
                    .peers()
                    .iter()
                    .filter(|(pid, p)| {
                        !p.expired && !p.unsigned_peer_api_only && peers.is_tunnel_peer_owner(**pid)
                    })
                    .map(|(_, p)| p.as_ref());
                self.env
                    .resolve_exit_node_in_tailnet(owned, peers.local_tailnet())
            })
        };
        let one_cgnat_route = one_cgnat_route_for(self_node, &if_name);
        let mut routes = host_routes_from_node(
            self_node,
            self.peers.as_deref(),
            if_name.clone(),
            accept_routes,
            exit_id.as_ref(),
            magic_dns_route,
            one_cgnat_route,
        );
        if self.env.enable_ipv6 {
            populate_v6_routes(
                &mut routes,
                self_node,
                self.peers.as_deref(),
                accept_routes,
                exit_id.as_ref(),
            );
        }
        populate_local_advertised_throws(
            &mut routes,
            &self.env.advertised_routes(),
            self.env.enable_ipv6,
        );
        routes.exit_node_allow_lan_access = self.env.exit_node_allow_lan_access();
        routes.exit_node_configured = self.env.exit_node().is_some();
        if let Err(e) = host.apply_routes(&routes) {
            tracing::error!(error = %e, "host route programming failed; TUN idle (fail-closed)");
            self.tun_error_tx
                .send_replace(Some(format!("TUN host route programming failed: {e}")));
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            if routes.exit_node_configured {
                let pre_routes = ts_host_net::HostRoutes {
                    if_name: routes.if_name.clone(),
                    exit_node_configured: true,
                    exit_node_allow_lan_access: routes.exit_node_allow_lan_access,
                    local_subnets: routes.local_subnets.clone(),
                    local_subnets_v6: routes.local_subnets_v6.clone(),
                    ..Default::default()
                };
                // Downgrade `host` IN-PLACE to the pre-TUN exit kill-switch first so RPDB rules
                // `5240..5267` and `table 5280` blackholes never disappear (`[H-04]`).
                if host.install_pre_tun_exit_killswitch(&pre_routes).is_ok() {
                    self.pre_tun_exit_guard =
                        Some(HostGuard::new(host, self.preserve_standby.clone()));
                    return;
                }
                host.teardown();
                match ts_host_net::host_net() {
                    Ok(mut fallback_host) => {
                        match fallback_host.install_pre_tun_exit_killswitch(&pre_routes) {
                            Ok(()) => {
                                self.pre_tun_exit_guard = Some(HostGuard::new(
                                    fallback_host,
                                    self.preserve_standby.clone(),
                                ));
                            }
                            Err(ks_err) => {
                                tracing::error!(
                                    error = %ks_err,
                                    "failed to re-install Linux pre-TUN exit kill-switch after apply_routes error"
                                );
                                fallback_host.teardown();
                            }
                        }
                    }
                    Err(ks_err) => {
                        tracing::error!(
                            error = %ks_err,
                            "failed to allocate HostNet for fallback Linux exit kill-switch"
                        );
                    }
                }
                return;
            }
            host.teardown();
            return; // device drops here -> interface torn down; overlay halves kept for retry.
        }
        let (Some(up), Some(down)) = (
            self.overlay_to_dataplane.take(),
            self.overlay_from_dataplane.take(),
        ) else {
            return;
        };
        self.tun_error_tx.send_replace(None);
        // Store the bits the `PeerState` re-apply path needs to rebuild the route set without a
        // fresh `StateUpdate`: the self node, the (stable) interface name, and the MagicDNS bool.
        self.self_node = Some(Arc::new(self_node.clone()));
        self.if_name = Some(if_name.clone());
        let desired_dns = host_dns_from_dns_config_with_exit(
            Some(&effective_dns_cfg),
            if_name,
            accept_dns,
            self.env.exit_node().is_some(),
        );
        let disabling_dns = desired_dns.nameservers.is_empty()
            || (!desired_dns.exit_global_dns && desired_dns.match_domains.is_empty());
        if !disabling_dns {
            self.dns_may_point_at_quad100 = true;
        }
        match host.apply_dns(&desired_dns) {
            Ok(()) => {
                let active = host.dns_backend_active();
                Self::record_dns_apply_ok(
                    &mut self.dns_may_point_at_quad100,
                    &mut self.last_host_dns,
                    &self.tun_dns_warning_tx,
                    &self.tun_dns_handled_tx,
                    desired_dns,
                    disabling_dns,
                    active,
                );
            }
            Err(e) => {
                // Best-effort: routes are already up. With MagicDNS on, the resolver now points at
                // `100.100.100.100` (intercepted in the UP pump below); with it off, nameservers are
                // empty (no-op).
                self.last_host_dns = None;
                self.tun_dns_handled_tx.send_replace(Some(disabling_dns));
                tracing::warn!(error = %e, "host dns programming failed (continuing; routes are up)");
            }
        }
        let mut initial_self_v4s = host.active_self_v4s();
        if initial_self_v4s.is_empty() && !self_node.tailnet_address.ipv4.addr().is_unspecified() {
            initial_self_v4s.push(self_node.tailnet_address.ipv4.addr());
        }
        let primary_self_v4 = initial_self_v4s
            .first()
            .copied()
            .unwrap_or_else(|| self_node.tailnet_address.ipv4.addr());
        self.host_guard = Some(HostGuard::new(host, self.preserve_standby.clone()));
        #[cfg(target_os = "linux")]
        if let Some((sock, state)) = pending_tamper_sock {
            self.tamper_guard = spawn_linux_tamper_watcher(
                sock,
                state,
                ctx.actor_ref().downgrade(),
                self.env.shutdown.clone(),
            );
        }
        let (self_v4_tx, self_v4_rx) = watch::channel(initial_self_v4s);
        self.applied_self_v4 = Some(self_v4_tx);
        set_tun_overlay_bind_v4(
            &self.dns_view,
            (!primary_self_v4.is_unspecified()).then_some(primary_self_v4),
        );
        self.ensure_peerapi_host(primary_self_v4);

        // UP: device -> {in-datapath MagicDNS responder | dataplane}.
        let dev_up = device.clone();
        let dns_view_rx = self.dns_view.subscribe();
        // Lazy handle to the forwarder overlay `Channel` used by MagicDNS forwarding (and by
        // the lazily-started DNS-over-TCP service netstack on first quad-100 TCP/53 packet).
        let dns_channel = self.channel.clone();
        // Keep the PeerAPI datapath's self v6 fresh: seed the shared watch from the node used
        // for this build. The datapath reads it per batch (via the receiver captured in
        // `peerapi_in_datapath`), so rotations reflected by StateUpdate land immediately
        // ([3A-5], [3B-6]).
        let v6 = self.self_node.as_ref().and_then(|node| {
            let v6 = node.tailnet_address.ipv6.addr();
            (!v6.is_unspecified()).then_some(v6)
        });
        self.applied_self_v6.send_replace(v6);
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let peerapi_in_datapath = self.env.peerapi_port.map(|port| {
            (
                port,
                self.applied_self_v6.subscribe(),
                up.clone(),
                self_v4_rx.clone(),
                self.dns_view.subscribe(),
                self.live_filter_rx.clone(),
                self.channel.clone(),
                device_config.mtu.get(),
                self.env.forward_exit_egress,
                self.env.exit_host_resolver(),
                self.env.exit_proxy.clone(),
            )
        });
        // Outbound five-tuple tracking shared between `up_pump` (records locally-originated
        // ephemeral flows) and the PeerAPI datapath (rejects spoofed stale SYNs targeting them)
        // ([3B-3], [RT3-4]).
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let peerapi_outbound =
            std::sync::Arc::new(std::sync::Mutex::new(PeerApiOutboundTable::new()));
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let up_outbound_track = Some(peerapi_outbound.clone());
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let up_outbound_track: Option<
            std::sync::Arc<std::sync::Mutex<PeerApiOutboundTable>>,
        > = None;

        let n_tun_queues = device.queue_count();
        self.tun_queues_tx.send_replace(n_tun_queues);
        let idle_trim_armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let idle_trim_notify = Arc::new(tokio::sync::Notify::new());
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let overlay_id = up.overlay_id();

        if n_tun_queues <= 1 {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if let Some(ov_id) = overlay_id {
                self.env.direct_bridge.register_overlay(
                    ov_id,
                    &device,
                    None,
                    &idle_trim_armed,
                    &idle_trim_notify,
                );
            }
            self.env.direct_bridge.configure_for_tun_queues(n_tun_queues);
            self._joinset.spawn(up_pump(
                dev_up,
                up,
                dns_view_rx,
                dns_channel,
                device_config.mtu.get(),
                self_v4_rx,
                up_outbound_track,
                self.env.shutdown.clone(),
                idle_trim_armed.clone(),
                idle_trim_notify.clone(),
            ));

            // DOWN: dataplane -> device (diverting PeerAPI TCP into an in-datapath netstack on
            // platforms without OS TUN interface pinning).
            let dev_down = device.clone();
            let mut guard = DownDispatcherGuard::new(down);
            self._joinset.spawn(async move {
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                let mut peerapi_tasks: JoinSet<()> = JoinSet::new();
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                let mut peerapi_tx: Option<netstack::WakingPipeSender> = None;
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                let mut peerapi_datapath = PeerApiDatapathTable::new(peerapi_outbound);
                const MAX_DOWN_COALESCED_PKTS: usize = 128;
                const IDLE_TRIM_AFTER: std::time::Duration = ts_packet::pool::POOL_IDLE_TRIM;
                let mut idle_wait: Option<std::time::Duration> = None;
                let mut fast_turns: u8 = 0;
                loop {
                    let mut bufs = if let Some(p) = guard.pending.take() {
                        fast_turns = fast_turns.saturating_add(1);
                        if fast_turns >= 16 {
                            fast_turns = 0;
                            guard.active = Some(p);
                            tokio::task::yield_now().await;
                            guard.active.take().unwrap_or_default()
                        } else {
                            p
                        }
                    } else {
                        match guard.down.try_recv() {
                            Ok(bufs) => {
                                let bufs = bufs.into_vec();
                                fast_turns = fast_turns.saturating_add(1);
                                if fast_turns >= 16 {
                                    fast_turns = 0;
                                    guard.active = Some(bufs);
                                    tokio::task::yield_now().await;
                                    guard.active.take().unwrap_or_default()
                                } else {
                                    bufs
                                }
                            }
                            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => break,
                            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {
                                fast_turns = 0;
                                if let Some(wait) = idle_wait {
                                    match tokio::time::timeout(wait, guard.down.recv()).await {
                                        Ok(Some(bufs)) => bufs.into_vec(),
                                        Ok(None) => break,
                                        Err(_elapsed) => {
                                            idle_trim_armed
                                                .store(false, std::sync::atomic::Ordering::Release);
                                            idle_wait = dev_down.trim_idle_buffers().await;
                                            continue;
                                        }
                                    }
                                } else if idle_trim_armed.load(std::sync::atomic::Ordering::Acquire)
                                {
                                    idle_wait = Some(IDLE_TRIM_AFTER);
                                    continue;
                                } else {
                                    tokio::select! {
                                        res = guard.down.recv() => {
                                            let Some(bufs) = res else {
                                                break;
                                            };
                                            bufs.into_vec()
                                        }
                                        () = idle_trim_notify.notified() => {
                                            idle_wait = Some(IDLE_TRIM_AFTER);
                                            continue;
                                        }
                                    }
                                }
                            }
                        }
                    };
                    while bufs.len() < MAX_DOWN_COALESCED_PKTS {
                        match guard.down.try_recv() {
                            Ok(more) => {
                                let mut more = more.into_vec();
                                let room = MAX_DOWN_COALESCED_PKTS - bufs.len();
                                if more.len() <= room {
                                    bufs.append(&mut more);
                                    ts_packet::pool::recycle_packet_vec(more);
                                } else {
                                    bufs.extend(more.drain(..room));
                                    guard.set_pending(more);
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                    if let Some((
                        port,
                        ref self_v6_rx,
                        ref up_for_peerapi,
                        ref self_v4_rx,
                        ref view_rx,
                        ref filter_rx,
                        ref fwd_ch,
                        mtu,
                        fwd_exit,
                        host_res,
                        ref exit_proxy,
                    )) = peerapi_in_datapath
                    {
                        let allowed = self_v4_rx.borrow().clone();
                        let self_v6 = *self_v6_rx.borrow();
                        let now = std::time::Instant::now();
                        bufs = intercept::filter_and_divert_peerapi_down_batch(
                            &mut peerapi_datapath,
                            &mut peerapi_tx,
                            bufs,
                            &allowed,
                            self_v6,
                            port,
                            now,
                            Some(async |marker| {
                                let (up_tx, mut down_rx) = spawn_tun_peerapi_netstack(
                                    &mut peerapi_tasks,
                                    mtu,
                                    port,
                                    self_v4_rx.clone(),
                                    view_rx.clone(),
                                    filter_rx.clone(),
                                    fwd_ch.clone(),
                                    fwd_exit,
                                    host_res,
                                    exit_proxy.clone(),
                                    Some(marker),
                                )
                                .await;
                                let up_reply = up_for_peerapi.clone();
                                peerapi_tasks.spawn(async move {
                                    while let Some(buf) = down_rx.recv_async().await {
                                        if up_reply
                                            .send(vec![ts_packet::PacketMut::from(&buf[..])])
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                });
                                up_tx
                            }),
                        )
                        .await;
                        if bufs.is_empty() {
                            ts_packet::pool::recycle_packet_vec(bufs);
                            idle_wait = Some(IDLE_TRIM_AFTER);
                            continue;
                        }
                    }
                    let tun_mtu = dev_down.mtu();
                    for pkt in bufs.iter_mut() {
                        clamp_tcp_syn_mss_in_place(pkt.as_mut(), tun_mtu);
                    }
                    let z_send = ZeroizingIter::new(bufs.drain(..));
                    let send_res = dev_down.send(z_send).await;
                    ts_packet::pool::recycle_packet_vec(bufs);
                    if let Err(e) = send_res {
                        tracing::warn!(error = %e, "tun send error");
                    }
                    idle_wait = Some(IDLE_TRIM_AFTER);
                }

                tracing::warn!("tun downlink shut down!");
            });
        } else {
            // Keep both single-queue TX inline and multi-queue RX inline disabled until all
            // `down_queue_worker` lanes and `down_dispatcher` (owning the sole strong
            // `Arc<DirectOverlayDownLanes>`) are spawned and registered on `direct_bridge`.
            self.env.direct_bridge.set_inline_enabled(false);
            self.env.direct_bridge.set_rx_inline_enabled(false);
            let lane_cap = per_queue_lane_cap(n_tun_queues);
            let udp_tx_cap = per_queue_udp_tx_cap(n_tun_queues);
            let shared_dns_tcp = SharedDnsTcpService::new();
            for q in 0..n_tun_queues {
                let (tx_lane_tx, tx_lane_rx) = tokio::sync::mpsc::channel(lane_cap);
                let (udp_tx_tx, udp_tx_rx) = tokio::sync::mpsc::channel(udp_tx_cap);
                self._joinset.spawn(udp_tx_worker(
                    q,
                    udp_tx_rx,
                    Arc::clone(&self.env.direct_bridge),
                    self.env.shutdown.clone(),
                ));
                self._joinset.spawn(tx_lane_worker(
                    q,
                    tx_lane_rx,
                    udp_tx_tx,
                    up.clone(),
                    self.env.shutdown.clone(),
                    idle_trim_armed.clone(),
                    idle_trim_notify.clone(),
                ));
                self._joinset.spawn(up_pump_queue(
                    q,
                    OutboundHandoff::MultiQueueLane(tx_lane_tx),
                    shared_dns_tcp.clone(),
                    dev_up.clone(),
                    up.clone(),
                    dns_view_rx.clone(),
                    dns_channel.clone(),
                    device_config.mtu.get(),
                    self_v4_rx.clone(),
                    up_outbound_track.clone(),
                    self.env.shutdown.clone(),
                    idle_trim_armed.clone(),
                    idle_trim_notify.clone(),
                ));
            }
            drop(up);

            let dev_down = device.clone();
            let mq_inline_rx = self.env.direct_bridge.multiqueue_rx_inline_default();
            let priority_cap = if mq_inline_rx {
                per_queue_priority_lane_cap(n_tun_queues)
            } else {
                // `[RT-I-3]`: When `KEEL_DISABLE_MULTIQUEUE_INLINE_RX=1` disables inline RX, all
                // inbound traffic routes through `down_dispatcher`; give `priority_txs` the full
                // `512 / N` downlink budget and skip allocating unused `direct_rx` buffers.
                lane_cap
            };
            let direct_down_cap = per_queue_direct_down_lane_cap(n_tun_queues);
            let mut priority_txs = Vec::with_capacity(n_tun_queues);
            let mut down_txs = mq_inline_rx.then(|| Vec::with_capacity(n_tun_queues));
            for q in 0..n_tun_queues {
                let (p_tx, p_rx) = tokio::sync::mpsc::channel(priority_cap);
                priority_txs.push(p_tx);
                let d_rx = if let Some(ref mut d_vec) = down_txs {
                    let (d_tx, d_rx) = tokio::sync::mpsc::channel(direct_down_cap);
                    d_vec.push(d_tx);
                    Some(d_rx)
                } else {
                    None
                };
                self._joinset.spawn(down_queue_worker(
                    q,
                    dev_down.clone(),
                    p_rx,
                    d_rx,
                    Some(Arc::clone(&self.env.direct_bridge)),
                    self.env.shutdown.clone(),
                    idle_trim_armed.clone(),
                    idle_trim_notify.clone(),
                ));
            }
            let down_txs = down_txs.map(Arc::new);
            self._joinset.spawn(down_dispatcher(
                dev_down,
                down,
                priority_txs,
                down_txs.clone(),
                Some(Arc::clone(&self.env.direct_bridge)),
                self.env.shutdown.clone(),
                Arc::clone(&idle_trim_armed),
                Arc::clone(&idle_trim_notify),
            ));
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if let (Some(ov_id), Some(down_txs_ref)) = (overlay_id, down_txs.as_ref()) {
                self.env.direct_bridge.register_overlay(
                    ov_id,
                    &device,
                    Some(down_txs_ref),
                    &idle_trim_armed,
                    &idle_trim_notify,
                );
            }
            drop(down_txs);
            self.env.direct_bridge.configure_for_tun_queues(n_tun_queues);
        }

        tracing::debug!(prefix = ?self_node.tailnet_address.ipv4, "TUN device created");
    }
}

/// Coalesced signal asking [`TunActor`] to verify and self-heal host TUN addresses, policy rules,
/// and `table 5280` routes against live kernel state (emitted by `NetmonSupervisor` on underlay
/// link changes and by the Linux RTNETLINK tamper watcher when `tailscale0` / `table 5280` /
/// `5240..=5267` entries are externally removed).
#[derive(Clone, Copy, Debug)]
#[cfg_attr(
    not(any(target_os = "linux", feature = "network-monitor")),
    allow(dead_code)
)]
pub(crate) struct ReconcileHostNet;

#[cfg(target_os = "linux")]
fn spawn_linux_tamper_watcher(
    sock: ts_host_net::HostTamperSocket,
    mut state: ts_host_net::HostTamperState,
    weak_slf: crate::actor::WeakActorRef<TunActor>,
    mut shutdown: watch::Receiver<bool>,
) -> Option<TamperWatcherGuard> {
    use std::time::Duration;
    use tokio::io::{Interest, unix::AsyncFd};

    const TAMPER_SETTLE: Duration = Duration::from_millis(250);
    const TAMPER_MAX_WAIT: Duration = Duration::from_secs(1);
    const MIN_RECONCILE_INTERVAL: Duration = Duration::from_secs(1);
    const MAX_BACKOFF_INTERVAL: Duration = Duration::from_secs(60);
    const MAX_INITIAL_DRAIN: usize = 256;
    const MAX_PACKETS_PER_TURN: usize = 64;

    #[expect(
        deprecated,
        reason = "ts_runtime forbids unsafe_code; HostTamperSocket privately owns an immutable OwnedFd upholding AsyncFd::register_with_interest invariants"
    )]
    let async_fd = match AsyncFd::with_interest(sock, Interest::READABLE) {
        Ok(fd) => fd,
        Err(e) => {
            tracing::warn!(error = %e, "failed to register Linux host-net tamper watcher with tokio");
            return None;
        }
    };

    let join = tokio::spawn(async move {
        if *shutdown.borrow() {
            return;
        }
        let mut last_reconcile: Option<tokio::time::Instant> = None;
        let mut consecutive_failures: u32 = 0;
        let mut pending_since: Option<tokio::time::Instant> = None;
        let timer = tokio::time::sleep(Duration::from_secs(0));
        tokio::pin!(timer);
        timer.as_mut().await;

        let arm_pending =
            |pending_since: &mut Option<tokio::time::Instant>,
             last_reconcile: Option<tokio::time::Instant>,
             consecutive_failures: u32,
             timer: &mut std::pin::Pin<&mut tokio::time::Sleep>| {
                let now = tokio::time::Instant::now();
                let interval = MIN_RECONCILE_INTERVAL
                    .saturating_mul(1u32 << consecutive_failures.min(6))
                    .min(MAX_BACKOFF_INTERVAL);
                let min_after_last = last_reconcile.map_or(now, |prev| prev + interval);
                let deadline = if let Some(first) = *pending_since {
                    (now + TAMPER_SETTLE)
                        .min(first + TAMPER_MAX_WAIT)
                        .max(min_after_last)
                } else {
                    *pending_since = Some(now);
                    (now + TAMPER_SETTLE).max(min_after_last)
                };
                timer.as_mut().reset(deadline);
            };

        // Drain any events queued between `bind()` (pre-`apply_routes`) and `AsyncFd` registration.
        for _ in 0..MAX_INITIAL_DRAIN {
            if *shutdown.borrow() {
                return;
            }
            match async_fd.get_ref().recv_step(&mut state) {
                Ok(true) => arm_pending(
                    &mut pending_since,
                    last_reconcile,
                    consecutive_failures,
                    &mut timer,
                ),
                Ok(false) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    tracing::warn!(error = %e, "Linux host-net tamper watcher initial drain failed");
                    return;
                }
            }
        }

        loop {
            tokio::select! {
                biased;

                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }

                () = &mut timer, if pending_since.is_some() => {
                    pending_since = None;
                    let Some(actor) = weak_slf.upgrade() else {
                        break;
                    };
                    tokio::select! {
                        biased;
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                break;
                            }
                        }
                        res = actor.ask(ReconcileHostNet) => {
                            let Ok(applied_ok) = res else {
                                break;
                            };
                            last_reconcile = Some(tokio::time::Instant::now());
                            if applied_ok {
                                consecutive_failures = 0;
                            } else {
                                consecutive_failures = consecutive_failures.saturating_add(1);
                                arm_pending(
                                    &mut pending_since,
                                    last_reconcile,
                                    consecutive_failures,
                                    &mut timer,
                                );
                            }
                        }
                    }
                }

                res = async_fd.readable() => {
                    let mut guard = match res {
                        Ok(g) => g,
                        Err(e) => {
                            tracing::warn!(error = %e, "Linux host-net tamper watcher readable wait failed");
                            break;
                        }
                    };
                    let mut hit_turn_cap = false;
                    for count in 0..MAX_PACKETS_PER_TURN {
                        if *shutdown.borrow() {
                            return;
                        }
                        let Ok(step) = guard.try_io(|inner| inner.get_ref().recv_step(&mut state)) else {
                            break;
                        };
                        match step {
                            Ok(tampered) => {
                                if tampered {
                                    arm_pending(
                                        &mut pending_since,
                                        last_reconcile,
                                        consecutive_failures,
                                        &mut timer,
                                    );
                                }
                                if count + 1 == MAX_PACKETS_PER_TURN {
                                    hit_turn_cap = true;
                                }
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "Linux host-net tamper watcher recv failed");
                                return;
                            }
                        }
                    }
                    if hit_turn_cap {
                        tokio::task::yield_now().await;
                    }
                }
            }
        }
    });

    Some(TamperWatcherGuard(join.abort_handle()))
}

/// Synchronous request sent after runtime route/exit-node preference updates so callers learn of
/// kernel `ip route` / `ip rule` programming failures immediately instead of silently succeeding.
pub(crate) struct ApplyRoutesNow;

impl TunActor {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn ensure_peerapi_host(&mut self, bind_ip: Ipv4Addr) {
        let Some(port) = self.env.peerapi_port else {
            return;
        };
        if let Some((active_ip, ref handle)) = self.peerapi_task {
            if active_ip == bind_ip && !handle.is_finished() {
                return;
            }
            handle.abort();
        }
        while self._joinset.try_join_next().is_some() {}
        let bind_addr = SocketAddr::new(bind_ip.into(), port);
        let channel = self.channel.clone();
        let view_rx = self.dns_view.subscribe();
        let filter_rx = self.live_filter_rx.clone();
        let forward_exit_egress = self.env.forward_exit_egress;
        let host_resolver = self.env.exit_host_resolver();
        let exit_proxy = self.env.exit_proxy.clone();
        let bind_lock = self.peerapi_bind_lock.clone();
        let tun_name = self
            .if_name
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| self.tun_config.name.clone().filter(|s| !s.is_empty()))
            .or_else(|| Some("keel0".to_owned()));
        let abort_handle = self._joinset.spawn(async move {
            let guard = bind_lock.lock().await;
            {
                crate::peerapi::serve_host(
                    bind_addr,
                    tun_name,
                    channel,
                    view_rx,
                    filter_rx,
                    forward_exit_egress,
                    host_resolver,
                    exit_proxy,
                )
                .await;
            }
            drop(guard);
        });
        self.peerapi_task = Some((bind_ip, abort_handle));
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn ensure_peerapi_host(&mut self, _bind_ip: Ipv4Addr) {}

    /// Synchronize `applied_self_v4` (`up_pump` source filter) and `peerapi::serve_host` with the
    /// ground-truth IPv4 address(es) currently active on the OS TUN interface (including when a
    /// post-commit cleanup step or double-fault rollback leaves both old and new `/32`s live).
    fn sync_from_host_self_v4(&mut self, host_active_v4s: Vec<Ipv4Addr>, routes_ok: bool) {
        if let Some(primary) = host_active_v4s.first().copied() {
            set_tun_overlay_bind_v4(
                &self.dns_view,
                (!primary.is_unspecified()).then_some(primary),
            );
            if let Some(tx) = &self.applied_self_v4 {
                tx.send_if_modified(|cur| {
                    if *cur == host_active_v4s {
                        false
                    } else {
                        *cur = host_active_v4s;
                        true
                    }
                });
            }
            self.ensure_peerapi_host(primary);
        } else if routes_ok
            && let Some(primary) = self
                .applied_self_v4
                .as_ref()
                .and_then(|tx| tx.borrow().first().copied())
        {
            self.ensure_peerapi_host(primary);
        }
    }

    fn record_dns_apply_ok(
        dns_may_point_at_quad100: &mut bool,
        last_host_dns: &mut Option<ts_host_net::HostDns>,
        tun_dns_warning_tx: &watch::Sender<Option<String>>,
        tun_dns_handled_tx: &watch::Sender<Option<bool>>,
        desired_dns: ts_host_net::HostDns,
        disabling_dns: bool,
        backend_active: bool,
    ) {
        if disabling_dns {
            *dns_may_point_at_quad100 = false;
            *last_host_dns = Some(desired_dns);
            tun_dns_warning_tx.send_replace(None);
            tun_dns_handled_tx.send_replace(Some(true));
        } else if backend_active {
            *last_host_dns = Some(desired_dns);
            tun_dns_warning_tx.send_replace(None);
            tun_dns_handled_tx.send_replace(Some(true));
        } else {
            *last_host_dns = None;
            tun_dns_warning_tx.send_replace(Some(
                "Host split-DNS backend (systemd-resolved / OpenWrt dnsmasq / FreeBSD openresolv) not detected; MagicDNS host programming deferred"
                    .to_owned(),
            ));
            tun_dns_handled_tx.send_replace(Some(false));
        }
    }

    /// Unified host route + OS resolver programming helper shared by `StateUpdate`, `PeerState` /
    /// `ApplyRoutesNow`, and `ReconcileHostNet`.
    ///
    /// Ordering invariants:
    /// - Enabling split-DNS (`!desired_dns.nameservers.is_empty() && !desired_dns.match_domains.is_empty()`):
    ///   program `100.100.100.100/32` routes FIRST, then point OS split-DNS at `100.100.100.100`.
    /// - Disabling split-DNS (`nameservers.is_empty() || match_domains.is_empty()`): revert OS
    ///   split-DNS FIRST, and keep `100.100.100.100/32` steered into the TUN (fail-closed absorb)
    ///   if revert fails.
    fn apply_host_routes_and_dns(
        &mut self,
        effective_dns_cfg: &ts_control::DnsConfig,
        accept_dns: bool,
        exit_id: Option<&ts_control::StableNodeId>,
        force_dns: bool,
        reconcile_mode: bool,
    ) -> Result<(), String> {
        let (routes_res, active_v4s) = if let (Some(guard), Some(self_node), Some(if_name)) = (
            self.host_guard.as_mut(),
            self.self_node.as_ref(),
            self.if_name.as_ref(),
        ) {
            let desired_dns = host_dns_from_dns_config_with_exit(
                Some(effective_dns_cfg),
                if_name.clone(),
                accept_dns,
                self.env.exit_node().is_some(),
            );
            let disabling_dns = desired_dns.nameservers.is_empty()
                || (!desired_dns.exit_global_dns && desired_dns.match_domains.is_empty());

            let route_magic_dns = effective_dns_cfg.magic_dns
                || (accept_dns && self.env.exit_node().is_some())
                || self.dns_may_point_at_quad100;
            let one_cgnat_route = one_cgnat_route_for(self_node, if_name);
            let accept_routes = self.env.accept_routes();
            let mut routes = host_routes_from_node(
                self_node,
                self.peers.as_deref(),
                if_name.clone(),
                accept_routes,
                exit_id,
                route_magic_dns,
                one_cgnat_route,
            );
            if self.env.enable_ipv6 {
                populate_v6_routes(
                    &mut routes,
                    self_node,
                    self.peers.as_deref(),
                    accept_routes,
                    exit_id,
                );
            }
            populate_local_advertised_throws(
                &mut routes,
                &self.env.advertised_routes(),
                self.env.enable_ipv6,
            );
            routes.exit_node_allow_lan_access = self.env.exit_node_allow_lan_access();
            routes.exit_node_configured = self.env.exit_node().is_some();

            let mut res = match guard.apply_routes(&routes) {
                Ok(()) => {
                    self.tun_error_tx.send_replace(None);
                    Ok(())
                }
                Err(e) => {
                    let msg = if reconcile_mode {
                        tracing::warn!(error = %e, "host route reconciliation failed; retaining prior routes");
                        format!("TUN host route reconciliation failed: {e}")
                    } else {
                        tracing::error!(error = %e, "host route update failed; retaining prior routes");
                        format!("TUN host route update failed: {e}")
                    };
                    self.tun_error_tx.send_replace(Some(msg.clone()));
                    Err(msg)
                }
            };

            if res.is_ok() && (force_dns || self.last_host_dns.as_ref() != Some(&desired_dns)) {
                if !disabling_dns {
                    self.dns_may_point_at_quad100 = true;
                }
                match guard.apply_dns(&desired_dns) {
                    Ok(()) => {
                        let active = guard.dns_backend_active();
                        Self::record_dns_apply_ok(
                            &mut self.dns_may_point_at_quad100,
                            &mut self.last_host_dns,
                            &self.tun_dns_warning_tx,
                            &self.tun_dns_handled_tx,
                            desired_dns,
                            disabling_dns,
                            active,
                        );
                        if disabling_dns
                            && !(effective_dns_cfg.magic_dns
                                || (accept_dns && self.env.exit_node().is_some()))
                        {
                            let magic_dns_net = ipnet::Ipv4Net::new_assert(MAGIC_DNS_IP, 32);
                            let before = routes.routed.len();
                            routes.routed.retain(|r| *r != magic_dns_net);
                            if routes.routed.len() != before
                                && let Err(e) = guard.apply_routes(&routes)
                            {
                                let msg = format!("TUN post-DNS-disable route update failed: {e}");
                                tracing::warn!(error = %e, "host route shrink after DNS disable failed");
                                self.tun_error_tx.send_replace(Some(msg.clone()));
                                res = Err(msg);
                            }
                        }
                    }
                    Err(e) => {
                        self.last_host_dns = None;
                        self.dns_may_point_at_quad100 = true;
                        self.tun_dns_warning_tx
                            .send_replace(Some(format!("Host DNS update failed: {e}")));
                        self.tun_dns_handled_tx.send_replace(Some(disabling_dns));
                        tracing::warn!(error = %e, disabling_dns, "host dns apply failed; retaining 100.100.100.100/32 absorb route");
                    }
                }
            }
            let active_v4s = guard.active_self_v4s();
            (res, active_v4s)
        } else {
            return Ok(());
        };

        self.sync_from_host_self_v4(active_v4s, routes_res.is_ok());
        routes_res
    }

    /// Refresh the in-datapath MagicDNS view (if peers are known) and re-apply host FIB routes &
    /// OS resolver configuration from the current `Env` cells + peer snapshot.
    fn refresh_peer_dns_and_apply_routes(&mut self) -> Result<(), String> {
        let self_expired_or_unsigned = self
            .dns_view
            .borrow()
            .self_node
            .as_ref()
            .is_some_and(|n| n.expired || n.unsigned_peer_api_only);
        // Resolve the configured exit node to a stable id ONCE against this peer set, reused for
        // both `exit_doh` (MagicDNS) and the host `/0` (route fold) so they cannot disagree.
        let exit_id = if self_expired_or_unsigned {
            None
        } else {
            self.peers.as_ref().and_then(|peers| {
                let owned = peers
                    .peers()
                    .iter()
                    .filter(|(pid, p)| {
                        !p.expired && !p.unsigned_peer_api_only && peers.is_tunnel_peer_owner(**pid)
                    })
                    .map(|(_, p)| p.as_ref());
                self.env
                    .resolve_exit_node_in_tailnet(owned, peers.local_tailnet())
            })
        };

        let accept_routes = self.env.accept_routes();
        let accept_dns = self.env.accept_dns();
        let exit_node_configured = self.env.exit_node().is_some();
        let (exit_doh, exit_node_unsatisfied) = if self_expired_or_unsigned {
            (None, exit_node_configured)
        } else if exit_node_configured {
            let resolved_peer = self.peers.as_ref().and_then(|peers| {
                exit_id.as_ref().and_then(|id| {
                    peers.peers().iter().find_map(|(pid, peer)| {
                        (!peer.expired
                            && !peer.unsigned_peer_api_only
                            && peers.is_tunnel_peer_owner(*pid)
                            && &peer.stable_id == id
                            && crate::magic_dns::peer_satisfies_exit_v4(peer, accept_routes, id))
                        .then_some(peer)
                    })
                })
            });
            (
                resolved_peer.and_then(|n| n.peerapi_doh_addr()),
                resolved_peer.is_none(),
            )
        } else {
            (None, false)
        };
        let peers_snapshot = self.peers.clone();
        let host_fallback_resolvers = (*self.env.host_fallback_resolvers()).clone();
        let local_subnets_v4 = local_throw_subnets_v4(&self.env.advertised_routes());
        let tun_overlay_bind_v4 = self
            .applied_self_v4
            .as_ref()
            .and_then(|tx| tx.borrow().first().copied());
        self.dns_view.send_modify(|view| {
            let mut next = (**view).clone();
            if let Some(peers) = peers_snapshot {
                next.peers = Some(peers);
            }
            next.exit_doh = exit_doh;
            next.accept_dns = accept_dns;
            next.host_fallback_resolvers = host_fallback_resolvers;
            next.accept_routes = accept_routes;
            next.exit_node_configured = exit_node_configured;
            next.exit_node_unsatisfied = exit_node_unsatisfied;
            if tun_overlay_bind_v4.is_some() {
                next.tun_overlay_bind_v4 = tun_overlay_bind_v4;
            }
            next.local_subnets_v4 = local_subnets_v4;
            *view = Arc::new(next);
        });
        let effective_dns_cfg = self.dns_view.borrow().cfg.clone();

        self.apply_host_routes_and_dns(
            &effective_dns_cfg,
            accept_dns,
            exit_id.as_ref(),
            false,
            false,
        )
    }

    /// Re-verify and self-heal host TUN address, link state, policy rules, `table 5280` routes,
    /// and any previously unapplied `HostDns` transition.
    fn reconcile_host_routes_only(&mut self) -> bool {
        ts_forwarder::invalidate_attached_subnets_cache();
        let exit_id = self.peers.as_ref().and_then(|peers| {
            let owned = peers
                .peers()
                .iter()
                .filter(|(pid, p)| {
                    !p.expired && !p.unsigned_peer_api_only && peers.is_tunnel_peer_owner(**pid)
                })
                .map(|(_, p)| p.as_ref());
            self.env
                .resolve_exit_node_in_tailnet(owned, peers.local_tailnet())
        });
        let accept_dns = self.env.accept_dns();
        let effective_dns_cfg = self.dns_view.borrow().cfg.clone();
        self.apply_host_routes_and_dns(
            &effective_dns_cfg,
            accept_dns,
            exit_id.as_ref(),
            false,
            true,
        )
        .is_ok()
    }
}

impl Message<ReconcileHostNet> for TunActor {
    type Reply = bool;

    async fn handle(
        &mut self,
        _msg: ReconcileHostNet,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.reconcile_host_routes_only()
    }
}

impl Message<ApplyRoutesNow> for TunActor {
    type Reply = Result<(), String>;

    async fn handle(
        &mut self,
        _msg: ApplyRoutesNow,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.refresh_peer_dns_and_apply_routes()
    }
}

impl Message<Arc<PeerState>> for TunActor {
    type Reply = ();

    async fn handle(&mut self, state: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        // Store the latest peer db so the host-FIB peer-route fold can be (re)computed: on the next
        // device build (if the device isn't up yet) and on this re-apply path (if it is).
        let had_peers = self.peers.is_some();
        self.peers = Some(state.peers.clone());
        if !(state.liveness_only && had_peers) {
            drop(self.refresh_peer_dns_and_apply_routes());
        }
    }
}

impl Message<crate::route_updater::ActiveExitNode> for TunActor {
    type Reply = ();

    async fn handle(
        &mut self,
        _msg: crate::route_updater::ActiveExitNode,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        if self.peers.is_some() {
            drop(self.refresh_peer_dns_and_apply_routes());
        }
    }
}

#[cfg(test)]
mod tests;
