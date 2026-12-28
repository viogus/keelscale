//! Per-peer path state and best-address selection.
//!
//! Mirrors the core of Go magicsock's `endpoint`/`addrSet`: for each peer we track a set of
//! candidate UDP endpoints (learned from the control netmap and from disco `CallMeMaybe`),
//! send disco pings to them, and promote the endpoint whose pong wins to be the peer's "best
//! address". WireGuard data for that peer is then sent to the best address.
//!
//! Selection rules, as Go's `handlePongConnLocked` applies them (`endpoint.go`):
//! - A path is *confirmed* when we receive a pong for a ping we sent to it.
//! - Only the path that just ponged is compared with the current best, through [`better_addr`]
//!   (Go `betterAddr`: latency with hysteresis, plus a bonus for a private, link-local or IPv6
//!   address). No other candidate's remembered latency takes part: a remembered reading does not
//!   prove a path is still alive, so scanning them would keep re-electing a dead path.
//! - The pong's path becomes the best when it is better than the current best, or when the
//!   current best is no longer trusted (the next confirmed pong replaces an untrusted best,
//!   whatever its old reading was).
//! - A best address is *trusted* until `trust_until`; after that it must be re-confirmed by
//!   a fresh pong or the peer falls back to DERP (the caller's responsibility). Only the best's
//!   own pong renews its trust; a rival's pong proves the rival works, not that the best is alive.
//! - Control can switch the keep-the-best-path-alive ping off entirely with the `silent-disco`
//!   node attribute, in which case an inbound packet on the best address is what keeps it trusted
//!   instead — see [`PeerPaths::set_heartbeat_disabled`].

use core::net::SocketAddr;
use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

use ts_keys::DiscoPublicKey;

use crate::{disco::TxId, quality::ProbeQuality};

/// How long a confirmed best path is trusted before it must be re-validated by a new pong.
///
/// Matches Go magicsock's `trustUDPAddrDuration` (6.5s).
pub const TRUST_DURATION: Duration = Duration::from_millis(6500);

/// Maximum age of remembered direct probe quality before it is discarded.
///
/// Idle relay-server paths are refreshed periodically; dropping stale samples prevents a single
/// transient RTT outlier (for example a pong delayed during a restart) from permanently skewing
/// relay ranking.
pub const REMEMBERED_QUALITY_MAX_AGE: Duration = Duration::from_secs(60);

/// Re-ping the best path once it is within this much of its `trust_until` expiry — *before* trust
/// lapses, not after. Go magicsock re-pings the active best path on a `heartbeatInterval` (3s)
/// cadence so trust is refreshed well inside the 6.5s `trustUDPAddrDuration` and an active direct
/// path never goes dark. With `TRUST_DURATION = 6.5s` a `3.5s` lead means a path is re-pinged once
/// it is ~3s old (= Go's heartbeat), leaving ample room for the global pinger (every
/// `PING_INTERVAL`, 2s in `ts_runtime::direct`) to re-ping and the pong to re-confirm before the
/// old trust window closes. Without this the path was re-pinged only *after* `trust_until` had
/// already passed, so `best_addr` returned `None` for a ping-interval + RTT every trust window and
/// the peer flapped direct↔DERP every ~6s.
///
/// No-flap timing invariant (spans crates): this must stay comfortably greater than
/// `ts_runtime::direct::PING_INTERVAL` (2s) plus a realistic best-path RTT, so the best is re-pinged
/// *and* re-pong-confirmed before `TRUST_DURATION` (6.5s) lapses. With 3.5s lead, 2s tick, and a
/// sub-second RTT the slack is ~1.5s. Changing `PING_INTERVAL` up, this down, or `TRUST_DURATION`
/// down can break it; keep the three in step (the `direct.rs` `PING_INTERVAL` doc carries the
/// reciprocal note).
const REFRESH_BEFORE_EXPIRY: Duration = Duration::from_millis(3500);

/// Whether path `a` (address, measured latency) is better than path `b`: Go magicsock `betterAddr`
/// (wgengine/magicsock/endpoint.go), minus its MTU and Geneve-relay branches, which do not apply to
/// direct candidates here.
///
/// Each side gets points for how much faster it is than the slower one, in percent, plus a bonus
/// for its address kind: loopback +50, link-local +30, private (RFC 1918 / ULA) +20, IPv6 +10. So a
/// LAN path beats a public one (often a hairpin through the local NAT) unless the public one is
/// clearly faster. An improvement of 1 point or less with no bonus on the other side is not
/// better, the hysteresis that stops the best path flapping between near-equal candidates.
pub(crate) fn better_addr(a: (SocketAddr, Duration), b: (SocketAddr, Duration)) -> bool {
    let ((a_addr, a_lat), (b_addr, b_lat)) = (a, b);
    if a_addr == b_addr {
        return false;
    }
    let pct = |fast: Duration, slow: Duration| -> i64 {
        // `100 - fast*100/slow`, in integer arithmetic like Go's.
        100 - i64::try_from(fast.as_nanos() * 100 / slow.as_nanos()).unwrap_or(100)
    };
    let (mut a_points, mut b_points) = (0i64, 0i64);
    if a_lat > b_lat && !a_lat.is_zero() {
        b_points = pct(b_lat, a_lat);
    } else if !b_lat.is_zero() {
        a_points = pct(a_lat, b_lat);
    }
    let kind = |ip: std::net::IpAddr| -> i64 {
        let class = if ip.is_loopback() {
            50
        } else if is_link_local_unicast(ip) {
            30
        } else if is_private(ip) {
            20
        } else {
            0
        };
        class + if ip.is_ipv6() { 10 } else { 0 }
    };
    a_points += kind(a_addr.ip());
    b_points += kind(b_addr.ip());
    if a_points <= 1 && b_points == 0 {
        return false;
    }
    a_points > b_points
}

/// Go `netip.Addr.IsLinkLocalUnicast`.
fn is_link_local_unicast(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_link_local(),
        std::net::IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Go `netip.Addr.IsPrivate`: RFC 1918 and RFC 4193 (fc00::/7).
fn is_private(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_private(),
        std::net::IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// A ping with no pong after this long is presumed lost; its in-flight record is pruned so the
/// `in_flight` map cannot grow unbounded for a peer whose paths never confirm (it would otherwise
/// gain an entry per candidate every `PING_INTERVAL`, forever). Mirrors the STUN in-flight TTL
/// discipline. Sized above any realistic RTT and the re-ping cadence.
const PING_TIMEOUT: Duration = Duration::from_secs(5);

/// Minimum time between *discovery* pings to a single candidate, matching Go magicsock's
/// `discoPingInterval` (= `tsconst.DefaultPingInterval`, 5s; the per-candidate
/// `now.Sub(st.lastPing) < discoPingInterval` skip in `sendDiscoPingsLocked`, `endpoint.go`). The
/// global pinger runs every 2s (`ts_runtime::direct::PING_INTERVAL`), but a candidate is re-pinged at
/// most once per this interval, so an unconfirmed/rival path is probed on Go's 5s cadence rather than
/// every 2s tick (a fingerprint).
///
/// In Go this floor is applied *uniformly* to every candidate inside `sendDiscoPingsLocked`,
/// including the best; Go keeps the best alive on a **separate, un-floored** path — `heartbeat`
/// pings `addrForSendLocked` (the trusted best) every `heartbeatInterval` via `pingHeartbeat`,
/// independent of the floor. [`candidates_to_ping`](PeerPaths::candidates_to_ping) folds those two Go
/// paths into one and so exempts the confirmed **best** from this floor explicitly: the best is still
/// re-pinged on the [`REFRESH_BEFORE_EXPIRY`] schedule. Flooring the best would delay its re-ping from
/// ~3s to the 6s tick, leaving < 0.5s before `TRUST_DURATION` lapses — one missed tick would take the
/// path dark, exactly the flap [`REFRESH_BEFORE_EXPIRY`] was added to fix. (Go's best-ping runs on the
/// 3s `heartbeatInterval`; this fork's 2s `PING_INTERVAL` is a slightly tighter, pre-existing cadence.)
///
/// The exemption is therefore also where control's `silent-disco` attribute lands: because it *is*
/// this fork's heartbeat, switching the heartbeat off is exactly withdrawing it, and the best then
/// falls back to being floored like any other candidate. See
/// [`set_heartbeat_disabled`](PeerPaths::set_heartbeat_disabled).
const DISCO_PING_INTERVAL: Duration = Duration::from_secs(5);

/// Minimum interval (`50ms`) between direct-UDP receive timestamp updates so high-PPS
/// bidirectional traffic avoids taking the `paths` mutex on every batch while keeping the
/// unanswered-TX detector continuously disarmed.
pub(crate) const DIRECT_RX_STAMP_THROTTLE: Duration = Duration::from_millis(50);

/// Window (`100ms`, `2 * DIRECT_RX_STAMP_THROTTLE`) during which a recent direct-UDP receive keeps
/// outbound direct sends from arming the rapid blackhole detector (`0` extra locks or wakeups in
/// steady-state bidirectional traffic).
const DIRECT_RX_FRESH_WINDOW: Duration = Duration::from_millis(100);

/// Lower/upper bounds (`150ms..=800ms`) on `4 * ewma_rtt` of outbound silence without any inbound
/// direct UDP packet before emitting the first rapid blackhole probe (`150ms` stays well above
/// Linux `40ms` delayed-ACK timers while scaling automatically up to `800ms` on high-RTT links).
const FAST_FAILOVER_SUSPECT_MIN: Duration = Duration::from_millis(150);
const FAST_FAILOVER_SUSPECT_MAX: Duration = Duration::from_millis(800);

/// Lower/upper bounds (`120ms..=500ms`) on `3 * ewma_rtt` spacing between rapid blackhole probes,
/// giving both LAN/regional links (`>= 6x..120x` RTT) and high-RTT links (`3x` RTT) full
/// round-trip headroom without false loss attribution.
const FAST_FAILOVER_PROBE_MIN: Duration = Duration::from_millis(120);
const FAST_FAILOVER_PROBE_MAX: Duration = Duration::from_millis(500);

/// Consecutive unanswered rapid blackhole probes (`3`) required to expire `trust_until` early
/// instead of waiting out the full `6.5s` `TRUST_DURATION`.
const FAST_FAILOVER_MAX_UNANSWERED: u8 = 3;

/// Window (`15s`) after outbound WireGuard data activity during which low-cadence padded `1200 B`
/// MTU probes validate the confirmed direct `best` path (`0` padded probes when idle or control-only).
const MTU_ACTIVE_DATA_WINDOW: Duration = Duration::from_secs(15);

/// Minimum RTT-scaled timeout (`1.5s`, up to `PING_TIMEOUT = 5s`) before an unanswered padded
/// `1200 B` MTU probe is evaluated for differential small-vs-large packet loss.
const MTU_PROBE_MIN_TIMEOUT: Duration = Duration::from_millis(1500);

/// Spacing (`2s`) between initial or suspect (`failures in 1..3`) padded MTU probes.
const MTU_PROBE_SUSPECT_INTERVAL: Duration = Duration::from_secs(2);

/// Steady-state cadence (`15s`, `~80 B/s` during active data transfers) for padded MTU validation
/// once a direct candidate has passed at least one `1200 B` probe.
const MTU_PROBE_VERIFIED_INTERVAL: Duration = Duration::from_secs(15);

/// Base background recovery re-probe cadence (`30s`) for a direct candidate flagged
/// `mtu_blackhole`, backed off exponentially (`30s -> 60s -> 120s -> 240s -> 300s`) across
/// repeated blackhole episodes until sustained verified health returns.
const MTU_RECOVERY_PROBE_INTERVAL: Duration = Duration::from_secs(30);
const MTU_RECOVERY_MAX_INTERVAL: Duration = Duration::from_secs(300);

/// Consecutive padded `1200 B` recovery `Pong`s (`2`) required to clear `mtu_blackhole` (keeping
/// `mtu_verified = false` on exit so the next `2s` tick immediately re-validates under bulk load).
const MTU_RECOVERY_CONFIRM_THRESHOLD: u8 = 2;

/// Consecutive differential padded-probe timeouts (`3`, each paired with a confirmed small `124 B`
/// `Pong` sent at/after the padded probe and `<= 25%` small-packet loss) required to flag
/// `mtu_blackhole`.
const MTU_BLACKHOLE_THRESHOLD: u8 = 3;
const MTU_DIFFERENTIAL_MAX_SMALL_LOSS_PCT: u8 = 25;

/// Minimum spacing (`250ms`) between `last_data_tx_at` updates on steady-state WireGuard TX bursts.
const DATA_TX_STAMP_THROTTLE: Duration = Duration::from_millis(250);

/// Next step computed by [`PeerPaths::step_fast_failover`] for an active peer with unanswered
/// outbound direct-UDP traffic.
#[derive(Debug, PartialEq, Eq)]
pub enum FastFailoverAction {
    /// Peer is idle, receiving healthy inbound traffic, under `silent-disco`, or has no trusted
    /// direct path to monitor.
    Idle,
    /// Re-check after this non-zero duration.
    Wait(Duration),
    /// Emit a rapid blackhole probe to `best` now and re-check after `next_wait`.
    Probe {
        best: SocketAddr,
        next_wait: Duration,
        became_degraded: bool,
    },
    /// Three rapid probes went unanswered: `trust_until` was cleared immediately and any eligible
    /// alternate candidates are returned for immediate discovery probing.
    ExpiredBest { discovery_addrs: Vec<SocketAddr> },
}

/// Latency at or below which the confirmed best path is "good enough" that we stop full-pinging the
/// other candidates — Go magicsock `goodEnoughLatency` (5ms), the `wantFullPingLocked` quiet-down.
/// On a good direct path (e.g. same-DC / LAN <5ms — common for the fork's public-VPS topology) this
/// reduces steady-state ping volume to just the best-path refresh, matching a stock client.
///
/// Matching Go's `wantFullPingLocked` precedence ladder exactly: once the best is good-enough, Go
/// returns `false` and **short-circuits before** the `UPGRADE_UDP_DIRECT_INTERVAL` rung — so a
/// good-enough best is quieted *indefinitely* (no periodic re-probe of the other candidates) until
/// either its trust lapses or its measured latency rises above this threshold. The best path itself
/// is still refreshed every cycle, so trust never lapses while it stays good. (A newly-learned
/// candidate is still probed once promptly even during the quiet period — see
/// [`candidates_to_ping`](PeerPaths::candidates_to_ping) — mirroring Go's ping-on-`CallMeMaybe`.)
const GOOD_ENOUGH_LATENCY: Duration = Duration::from_millis(5);

/// How often to full-ping every candidate to discover a better path when the best is *working but
/// mediocre* — Go magicsock `upgradeUDPDirectInterval` (1 min), the final rung of
/// `wantFullPingLocked`. This rung is reached **only when the best's latency is above**
/// `GOOD_ENOUGH_LATENCY` (the good-enough rung short-circuits first), so it does NOT re-probe a
/// good-enough (≤5ms) path — it periodically looks for an upgrade away from a usable-but-slow direct
/// path without per-2s-tick chatter.
const UPGRADE_UDP_DIRECT_INTERVAL: Duration = Duration::from_secs(60);

/// How long after the last traffic with a peer this node keeps discovering and heartbeating its
/// paths — Go magicsock `sessionActiveTimeout` (45s, `magicsock.go`).
///
/// Go only runs `endpoint.heartbeat` while `now.Sub(de.lastSendExt) <= sessionActiveTimeout`
/// (`endpoint.go`). Once a peer goes quiet, no more discovery pings or `CallMeMaybe`s are sent to
/// it, its direct path's trust lapses, and it rides DERP until traffic resumes.
pub const SESSION_ACTIVE_TIMEOUT: Duration = Duration::from_secs(45);

/// Maximum number of [`CandidateSource::Learned`] candidate endpoints tracked per peer.
///
/// Anti-amplification (the per-peer accumulation bound complementing the per-message
/// [`MAX_INBOUND_CALLMEMAYBE_ENDPOINTS`][crate::disco::MAX_INBOUND_CALLMEMAYBE_ENDPOINTS] cap):
/// learned candidates (from `CallMeMaybe` / inbound-ping sources) persist across netmap reconcile,
/// so without this a peer drip-feeding fresh addresses across many messages could grow this node's
/// disco-ping target set (each emitted from the real host socket) without limit. Sized at 2× the
/// per-message cap: a real peer advertises at most its own reflexive set, itself bounded by
/// `MAX_REFLEXIVE_ADDRS` (16) — so 32 admits roughly two full legitimate advertisements before
/// clamping, while bounding abuse. Netmap candidates are not counted (control-authoritative,
/// already bounded by reconcile).
///
/// At the cap a new learned endpoint evicts the one the peer named least recently (never the
/// current best), so the cap bounds the set without locking out a peer that moved. Refusing the new
/// endpoint instead, as this tree used to, left a peer that had filled the set with stale
/// symmetric-NAT mappings unable to be learned anywhere new: its pings were answered, but its
/// WireGuard from the new address had no `addr -> disco` attribution and was dropped.
///
/// Go expires learned endpoints by time instead (`endpointState.shouldDeleteLocked`,
/// wgengine/magicsock/endpoint.go:456-467: 45 s since `lastGotPing`, `sessionActiveTimeout` at
/// magicsock.go:4024; `CallMeMaybe` endpoints are replaced per message, endpoint.go:1994-1999) and
/// prunes past 100 endpoints (endpoint.go:1630-1638). This tree does not, because here a learned
/// candidate also carries the address's attribution, without which WireGuard from it is dropped.
/// Go's address-to-peer map (`peerMap.setNodeKeyForEpAddr`, magicsock.go:2582) does not expire
/// with the candidate, and Go hands WireGuard from an unknown address to wireguard-go anyway
/// (`lazyEndpoint`, magicsock.go:1903-1905). Expiring by time here would drop the WireGuard of a peer
/// that sends data without pinging, as one under `silent-disco` does.
pub(crate) const MAX_LEARNED_CANDIDATES_PER_PEER: usize = 32;

/// Hard upper bound on control-netmap-advertised candidates retained for one peer. The control
/// wire format bounds each node slice to this many items, but a merge with a pre-rotation
/// `PeerPaths` must enforce the same bound locally as well.
pub(crate) const MAX_NETMAP_CANDIDATES_PER_PEER: usize = 1024;

/// Maximum candidates probed by one `CallMeMaybe`-triggered sweep. The per-peer learned set can
/// hold hundreds of addresses; fanning out an authenticated but frequent `CallMeMaybe` to all of
/// them turns one small DERP frame into a large burst of direct probes. Rotate through the set
/// across events (least-recently-pinged first) so every candidate is still probed over time.
pub(crate) const MAX_FORCE_PING_SWEEP: usize = 8;

/// Where a candidate endpoint came from, which decides how it is reconciled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum CandidateSource {
    /// Advertised by the control netmap. Authoritative and reconciled on every netmap update:
    /// a netmap candidate that control stops advertising is pruned.
    Netmap,
    /// Confirmed by a solicited UDP `Pong` answering our outbound `Ping` (`[H-06]`, `[M-04]`).
    /// Preserved across netmap updates; eligible for verified `addr_to_disco` and pre-AEAD exemptions.
    Learned,
    /// Observed as the source of an inbound UDP `Ping` before return routability is confirmed by a
    /// solicited `Pong` (`[M-04]`). Preserves passive cold-start attribution without blocking real
    /// peers' verified claims or bypassing pre-AEAD sender buckets.
    InboundPing,
    /// Peer-claimed endpoint from a DERP `CallMeMaybe` (`[H-07]`). Probed actively over UDP, but
    /// NEVER populates `addr_to_disco` or blocks other peers' authoritative/verified claims until
    /// confirmed by direct UDP traffic.
    #[default]
    CallMeMaybe,
}

/// State of a single candidate endpoint for a peer.
#[derive(Debug, Clone, Default)]
struct Candidate {
    /// Round-trip latency from the most recent successful ping/pong, if any.
    latency: Option<Duration>,
    /// How this endpoint was learned (decides reconcile behavior).
    source: CandidateSource,
    /// When we last *sent* a discovery ping to this endpoint, if ever. Gates the per-candidate
    /// `DISCO_PING_INTERVAL` floor so a non-best candidate is re-probed on Go's 5s cadence rather
    /// than every 2s pinger tick. Stamped at send time (in [`PeerPaths::note_ping_sent`]) — matching
    /// Go's `st.lastPing = now` at ping dispatch — so a candidate whose pong is lost still waits the
    /// full interval before the next probe.
    last_ping: Option<Instant>,
    /// When an authenticated disco message (an inbound ping from this address, or a `CallMeMaybe`
    /// listing it) last named this endpoint. Learned candidates only; decides which one is evicted
    /// when the learned set is full.
    last_learned: Option<Instant>,
    /// The local interface IP on which our wildcard underlay socket observed a response or probe
    /// from this candidate, used via `IP_PKTINFO`/`IPV6_PKTINFO` so multi-homed hosts keep a
    /// symmetric source IP.
    local_ip: Option<core::net::IpAddr>,
    /// Set when `UDP_SEGMENT` (UDP GSO) repeatedly fails on this specific candidate path (`EIO`,
    /// `EMSGSIZE`, `EOPNOTSUPP`, or path-specific `EINVAL`), avoiding repeated failing `sendmsg`
    /// syscalls on software interfaces like PPPoE without disabling GSO for other peers/paths.
    gso_disabled: bool,
    /// Rolling EWMA RTT + 8-probe delivery bitmap for this candidate endpoint.
    quality: ProbeQuality,
    /// When `quality` was last updated from a pong or attributed loss.
    quality_at: Option<Instant>,
    /// True once a solicited `Pong` returned from the exact canonical `(ip, port)` of this
    /// candidate (`RT2 H-1`, `Dual 2A M-3`), preserved across netmap reconcile.
    source_verified: bool,
    /// True once at least one solicited `Pong` answered a padded `1200 B` MTU probe on this
    /// candidate (cleared on `mtu_blackhole`, `invalidate_best`, or `invalidate_disco_path`).
    mtu_verified: bool,
    /// True when `MTU_BLACKHOLE_THRESHOLD` consecutive padded `1200 B` MTU probes timed out while
    /// contemporaneous small `124 B` Disco `Ping`s succeeded with low loss.
    mtu_blackhole: bool,
    /// Consecutive differential padded-probe timeouts observed since the last padded `Pong`.
    mtu_probe_failures: u8,
    /// Consecutive recovery padded `Pong`s observed while `mtu_blackhole` is active (`0..2`).
    mtu_recovery_successes: u8,
    /// When the most recent recovery padded `Pong` arrived while `mtu_blackhole` was active
    /// (stamped only on `Pong` receipt, never on probe send, so retried/cancelled sends cannot
    /// artificially keep partial recovery progress alive past `REMEMBERED_QUALITY_MAX_AGE`).
    last_mtu_recovery_pong_at: Option<Instant>,
    /// Repeated `mtu_blackhole` episode count driving `30s..=300s` exponential recovery backoff.
    mtu_blackhole_episodes: u8,
    /// Consecutive verified `1200 B` `Pong`s observed since clearing `mtu_blackhole` (resets
    /// `mtu_blackhole_episodes` once `>= 2`).
    mtu_verified_streak: u8,
    /// When we last sent a padded `1200 B` MTU probe to this candidate.
    last_mtu_probe_at: Option<Instant>,
    /// `sent` timestamp of the most recent small (`124 B`) Disco `Ping` answered by a `Pong` on
    /// this candidate (prevents delayed pre-outage pongs from faking differential health).
    last_small_pong_sent_at: Option<Instant>,
}

impl Candidate {
    #[inline]
    fn has_fresh_recovery_progress(&self, now: Instant) -> bool {
        self.mtu_recovery_successes > 0
            && self
                .last_mtu_recovery_pong_at
                .is_some_and(|prev| now.saturating_duration_since(prev) <= REMEMBERED_QUALITY_MAX_AGE)
    }

    #[inline]
    fn mtu_recovery_interval(&self, now: Instant) -> Duration {
        if self.has_fresh_recovery_progress(now) {
            return MTU_PROBE_SUSPECT_INTERVAL;
        }
        let shift = self.mtu_blackhole_episodes.saturating_sub(1).min(4);
        MTU_RECOVERY_PROBE_INTERVAL
            .saturating_mul(1u32 << shift)
            .min(MTU_RECOVERY_MAX_INTERVAL)
    }
}

/// Read-only diagnostic snapshot of a single direct UDP candidate endpoint for `keel path`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectCandidateDiag {
    pub addr: SocketAddr,
    pub source: &'static str,
    pub local_ip: Option<core::net::IpAddr>,
    pub is_best_trusted: bool,
    pub last_rtt: Option<Duration>,
    pub ewma_rtt: Option<Duration>,
    pub loss_pct: u8,
    pub sample_count: u8,
    pub effective_score_ms: Option<u64>,
    pub is_degraded: bool,
    pub gso_disabled: bool,
    pub mtu_verified: bool,
    pub mtu_blackhole: bool,
}
/// The outcome of adding learned candidates: the addresses now in the candidate set, and the
/// learned addresses evicted to keep the set within `MAX_LEARNED_CANDIDATES_PER_PEER`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LearnedCandidates {
    /// Addresses in the candidate set after the call (newly inserted, or already present).
    pub accepted: Vec<SocketAddr>,
    /// Learned addresses removed to make room.
    pub evicted: Vec<SocketAddr>,
}

/// A ping we sent and are awaiting a pong for.
#[derive(Debug, Clone, Copy)]
struct InFlight {
    to: SocketAddr,
    sent: Instant,
    track_loss: bool,
    is_mtu_probe: bool,
    prev_mtu_probe_at: Option<Instant>,
    /// `Some(previous_stamp)` if and only if dispatching this probe wrote
    /// `PeerPaths::last_mtu_recovery_probe_at = Some(sent)`.
    prev_peer_recovery_at: Option<Option<Instant>>,
}

/// Tracks all candidate paths to a single peer and which one is currently best.
#[derive(Debug, Default)]
pub struct PeerPaths {
    candidates: HashMap<SocketAddr, Candidate>,
    in_flight: HashMap<TxId, InFlight>,
    best: Option<SocketAddr>,
    /// Whether the candidate currently held in [`best`](Self::best) was confirmed by an exact
    /// source-verified pong under the peer's current active disco key. The stored best survives a
    /// disco-key rotation ([`invalidate_disco_path`](Self::invalidate_disco_path)) as a bare
    /// re-probe hint, but the verification does not: an unverified retained best is never proof
    /// that the peer still owns the path (`Dual 2B-2`).
    best_source_verified: bool,
    trust_until: Option<Instant>,
    /// When we last full-pinged *every* candidate (the discovery sweep), if ever. Gates the
    /// `UPGRADE_UDP_DIRECT_INTERVAL` periodic re-probe that overrides the `GOOD_ENOUGH_LATENCY`
    /// quiet-down (Go magicsock's `lastFullPing` feeding `wantFullPingLocked`).
    last_full_ping: Option<Instant>,
    /// Control has told this node to stop heartbeating this peer — Go magicsock's per-endpoint
    /// `heartbeatDisabled`, which `Conn.debugFlagsLocked` fills from the `silent-disco` node
    /// attribute and `endpoint.updateFromNode` stamps onto every endpoint.
    ///
    /// Two reads, and the second is not optional:
    ///
    /// - [`candidates_to_ping`](Self::candidates_to_ping) stops exempting the confirmed best from
    ///   the `DISCO_PING_INTERVAL` floor. That exemption *is* this fork's heartbeat (see
    ///   [`DISCO_PING_INTERVAL`]), so dropping it is Go's `heartbeat` returning early and
    ///   `noteTxActivityExtTriggerLocked` never arming the timer, folded into the one place this
    ///   tree schedules pings.
    /// - [`note_recv_activity`](Self::note_recv_activity) extends `trust_until` when a packet
    ///   arrives from the best address. With the heartbeat gone nothing else re-confirms the path,
    ///   so without this arm `TRUST_DURATION` would lapse on a path carrying live data and the peer
    ///   would be demoted to DERP — strictly worse than not porting the flag at all.
    ///
    /// Set by the netmap push ([`set_heartbeat_disabled`](Self::set_heartbeat_disabled)); `false`
    /// (the default) is byte-for-byte the previous behaviour.
    heartbeat_disabled: bool,
    /// When this peer last had traffic, or an explicit ping — Go magicsock's `lastSendExt`. `None`
    /// until the first one. Discovery and the heartbeat run only while this is within
    /// [`SESSION_ACTIVE_TIMEOUT`]; see [`pings_due`](Self::pings_due).
    last_active: Option<Instant>,
    /// When the current continuous active session started (stamped on each idle -> active edge).
    /// Gives direct Disco probes a brief cold-start head start before allocating a standby
    /// `PeerRelay` under `PathPolicy::Auto`.
    active_since: Option<Instant>,
    /// Peer's secondary known disco key (the inactive slot from `EndpointDisco`, e.g. a control
    /// key superseded by an earlier TSMP advertisement that became stale after peer restart).
    inactive_disco: Option<DiscoPublicKey>,
    /// Which peer disco key sealed the pong that last confirmed [`best`](Self::best).
    confirmed_by: Option<DiscoPublicKey>,
    /// When the currently held best was last confirmed by a matching pong. Used to reject stale
    /// inactive-key pongs that would otherwise clear a newer active-key confirmation.
    best_confirmed_at: Option<Instant>,
    /// Up to 4 recent pre-AEAD UDP WireGuard-shaped datagrams `(src, local_ip, rx_at)` observed
    /// from `best` under silent-disco so multi-homed forged packets cannot clobber the real slot
    /// before WireGuard AEAD verifies (`RT2 M-3`).
    pending_udp_rx: [Option<(SocketAddr, Option<core::net::IpAddr>, Instant)>; 4],
    /// Most recent authenticated direct-UDP receive timestamp from this peer (solicited Disco
    /// `Pong`, authenticated inbound `Ping` from `best`, or AEAD-verified WireGuard data from
    /// `best`), throttled to [`DIRECT_RX_STAMP_THROTTLE`].
    last_direct_rx_at: Option<Instant>,
    /// Earliest outbound direct-UDP send timestamp not yet answered by any authenticated direct
    /// inbound packet (`last_direct_rx_at >= unanswered_direct_tx_since`).
    unanswered_direct_tx_since: Option<Instant>,
    /// Consecutive rapid blackhole probes sent during the current unanswered-TX window.
    fast_probes_sent: u8,
    /// Timestamp when the most recent rapid blackhole probe was sent.
    last_fast_probe_at: Option<Instant>,
    /// `TxId` of the currently pending rapid blackhole probe so its timeout attributes loss
    /// immediately at `probe_spacing` and disarms `track_loss` in `in_flight` to prevent
    /// double-counting at `PING_TIMEOUT`.
    pending_fast_probe_txid: Option<TxId>,
    /// Whether `best_addr` was trusted on the previous pinger/failover check, allowing `Some -> None`
    /// natural trust expiry to wake `path_confirmed_notify` immediately.
    was_trusted_on_last_tick: bool,
    /// Most recent outbound WireGuard data send timestamp (throttled to `DATA_TX_STAMP_THROTTLE`).
    last_data_tx_at: Option<Instant>,
    /// Peer-level timestamp of the most recent recovery `1200 B` probe emitted toward a
    /// `mtu_blackhole` candidate so multiple blackholed endpoints never probe every `2s` tick.
    last_mtu_recovery_probe_at: Option<Instant>,
    /// Sticky edge latch set whenever any candidate's `mtu_blackhole` transitions `false <-> true`.
    mtu_state_changed: bool,
}

impl PeerPaths {
    /// Add candidate endpoints from the given source. New endpoints start unconfirmed; existing
    /// ones keep their measured state. A netmap-advertised endpoint upgrades a previously-learned
    /// one to [`CandidateSource::Netmap`] (so control's authority subsumes the learned path), but
    /// a learned endpoint never downgrades a netmap one.
    ///
    /// Anti-amplification: the number of [`CandidateSource::Learned`] candidates a single peer can
    /// accumulate is bounded by [`MAX_LEARNED_CANDIDATES_PER_PEER`]. The per-message cap in
    /// `disco::open` bounds one `CallMeMaybe`, but a peer could otherwise send many of them over
    /// time (each carrying fresh addresses) to grow the learned set without limit. Once at the cap,
    /// a *new* learned endpoint evicts the learned candidate that an authenticated disco message
    /// named least recently, so the set stays bounded and a peer that moved is still learned at its
    /// new address. The current best path is never evicted. Netmap (control-authoritative)
    /// candidates are bounded by [`MAX_NETMAP_CANDIDATES_PER_PEER`]; new netmap endpoints beyond
    /// the cap are dropped (and a merge with a pre-rotation `PeerPaths` cannot grow past it).
    ///
    /// Returns the addresses accepted into the candidate set (newly inserted, or already present)
    /// and the learned addresses evicted to make room. The caller uses both to keep the socket's
    /// reverse `addr -> disco` attribution map in lockstep with the candidate set.
    fn add_candidates(
        &mut self,
        endpoints: impl IntoIterator<Item = SocketAddr>,
        source: CandidateSource,
        now: Instant,
    ) -> LearnedCandidates {
        let mut out = LearnedCandidates::default();
        // Every address this call names is protected from eviction by it, wherever it sits in the
        // list: evicting one named later would only drop its state and re-add it.
        let endpoints: Vec<SocketAddr> = endpoints.into_iter().collect();
        for &ep in &endpoints {
            if matches!(source, CandidateSource::Netmap)
                && self.netmap_candidate_count() >= MAX_NETMAP_CANDIDATES_PER_PEER
                && self
                    .candidates
                    .get(&ep)
                    .is_none_or(|c| c.source != CandidateSource::Netmap)
            {
                tracing::debug!(
                    %ep,
                    "dropping netmap candidate: peer at MAX_NETMAP_CANDIDATES_PER_PEER"
                );
                continue;
            }
            if matches!(
                source,
                CandidateSource::Learned
                    | CandidateSource::InboundPing
                    | CandidateSource::CallMeMaybe
            ) && !self.candidates.contains_key(&ep)
                && self.learned_candidate_count() >= MAX_LEARNED_CANDIDATES_PER_PEER
            {
                let Some(stalest) = self.stalest_evictable_learned(&endpoints) else {
                    tracing::debug!(
                        %ep,
                        "dropping learned candidate: peer at MAX_LEARNED_CANDIDATES_PER_PEER"
                    );
                    continue;
                };
                tracing::debug!(
                    %ep,
                    evicted = %stalest,
                    "learned set full; evicting the least recently named learned candidate"
                );
                self.candidates.remove(&stalest);
                self.in_flight.retain(|_, inflight| inflight.to != stalest);
                out.evicted.push(stalest);
            }
            let existed = self.candidates.contains_key(&ep);
            let cand = self.candidates.entry(ep).or_default();
            match source {
                CandidateSource::Netmap => cand.source = CandidateSource::Netmap,
                CandidateSource::Learned => {
                    if !existed
                        || matches!(
                            cand.source,
                            CandidateSource::InboundPing | CandidateSource::CallMeMaybe
                        )
                    {
                        cand.source = CandidateSource::Learned;
                    }
                    cand.source_verified = true;
                    cand.last_learned = Some(now);
                }
                CandidateSource::InboundPing => {
                    if !existed || cand.source == CandidateSource::CallMeMaybe {
                        cand.source = CandidateSource::InboundPing;
                    }
                    cand.last_learned = Some(now);
                }
                CandidateSource::CallMeMaybe => {
                    if !existed {
                        cand.source = CandidateSource::CallMeMaybe;
                    }
                    cand.last_learned = Some(now);
                }
            }
            out.accepted.push(ep);
        }
        out
    }

    /// The learned candidate an authenticated disco message named least recently, excluding the
    /// current best path and the addresses `named_now` (every address the message being added
    /// names, so it never evicts its own endpoints). Ties (and candidates with no stamp) break on
    /// the address so the choice is deterministic.
    fn stalest_evictable_learned(&self, named_now: &[SocketAddr]) -> Option<SocketAddr> {
        self.candidates
            .iter()
            .filter(|(addr, c)| {
                matches!(
                    c.source,
                    CandidateSource::Learned
                        | CandidateSource::InboundPing
                        | CandidateSource::CallMeMaybe
                ) && self.best != Some(**addr)
                    && !named_now.contains(addr)
            })
            .min_by_key(|(addr, c)| (c.last_learned, **addr))
            .map(|(addr, _)| *addr)
    }

    /// The number of candidates currently tracked with non-netmap sources (`Learned` + `InboundPing` + `CallMeMaybe`).
    fn learned_candidate_count(&self) -> usize {
        self.candidates
            .values()
            .filter(|c| {
                matches!(
                    c.source,
                    CandidateSource::Learned
                        | CandidateSource::InboundPing
                        | CandidateSource::CallMeMaybe
                )
            })
            .count()
    }

    fn netmap_candidate_count(&self) -> usize {
        self.candidates
            .values()
            .filter(|c| c.source == CandidateSource::Netmap)
            .count()
    }

    /// Add candidate endpoints advertised by the control netmap.
    pub fn add_netmap_candidates(&mut self, endpoints: impl IntoIterator<Item = SocketAddr>) {
        self.add_candidates(endpoints, CandidateSource::Netmap, Instant::now());
    }

    /// Add candidate endpoints learned from authenticated disco traffic, returning the addresses
    /// accepted. See [`add_learned_candidates_at`](Self::add_learned_candidates_at), which also
    /// reports the addresses evicted at `MAX_LEARNED_CANDIDATES_PER_PEER`.
    pub fn add_learned_candidates(
        &mut self,
        endpoints: impl IntoIterator<Item = SocketAddr>,
    ) -> Vec<SocketAddr> {
        self.add_learned_candidates_at(endpoints, Instant::now())
            .accepted
    }

    /// Add candidate endpoints learned from authenticated disco traffic at `now`. Each one is
    /// stamped as named at `now`, so a source the peer keeps pinging from ranks ahead of every
    /// address it named earlier when the full set must evict one. No address named in this call is
    /// evicted by it. The caller (`MagicSock::add_peer_endpoints`) attributes the accepted
    /// addresses in the reverse `addr -> disco` map and releases the evicted ones, keeping that map
    /// bounded in lockstep with the capped candidate set.
    pub fn add_learned_candidates_at(
        &mut self,
        endpoints: impl IntoIterator<Item = SocketAddr>,
        now: Instant,
    ) -> LearnedCandidates {
        self.add_candidates(endpoints, CandidateSource::Learned, now)
    }

    /// Add candidates observed on inbound UDP `Ping` frames before a solicited `Pong` proves
    /// return routability (`[M-04]`).
    pub fn add_inbound_ping_candidates_at(
        &mut self,
        endpoints: impl IntoIterator<Item = SocketAddr>,
        now: Instant,
    ) -> LearnedCandidates {
        self.add_candidates(endpoints, CandidateSource::InboundPing, now)
    }

    /// Merge candidates from `other` into `self` while preserving each candidate's original
    /// `CandidateSource` and `last_learned` timestamp so unverified `CallMeMaybe` / `InboundPing`
    /// entries are never promoted to `Learned` without a solicited `Pong` (`[L-04]`) and stale
    /// pre-rotation candidates never evict fresher post-rotation candidates. Returns any
    /// addresses evicted from `self` so the caller can keep `addr_to_disco` / `connected` synced.
    pub fn merge_candidates_preserving_source(
        &mut self,
        other: &PeerPaths,
        now: Instant,
    ) -> Vec<SocketAddr> {
        let mut evicted = Vec::new();
        let netmap_addrs: Vec<(SocketAddr, bool)> = other
            .candidates
            .iter()
            .filter(|(_, c)| c.source == CandidateSource::Netmap)
            .map(|(&a, c)| (a, c.source_verified))
            .collect();
        if !netmap_addrs.is_empty() {
            let raw: Vec<SocketAddr> = netmap_addrs.iter().map(|&(a, _)| a).collect();
            let res = self.add_candidates(raw, CandidateSource::Netmap, now);
            evicted.extend(res.evicted);
            for (a, verified) in netmap_addrs {
                if verified
                    && res.accepted.contains(&a)
                    && let Some(dst) = self.candidates.get_mut(&a)
                {
                    dst.source_verified = true;
                }
            }
        }

        let mut learned: Vec<(SocketAddr, CandidateSource, bool, Option<Instant>)> = other
            .candidates
            .iter()
            .filter(|(_, c)| c.source != CandidateSource::Netmap)
            .map(|(&a, c)| (a, c.source, c.source_verified, c.last_learned))
            .collect();
        // Process freshest candidates first so older pre-rotation entries never displace newer ones.
        learned.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| a.0.cmp(&b.0)));

        let rank = |s: CandidateSource| match s {
            CandidateSource::Netmap => 3u8,
            CandidateSource::Learned => 2u8,
            CandidateSource::InboundPing => 1u8,
            CandidateSource::CallMeMaybe => 0u8,
        };

        // Every address this merge carries must be protected from eviction while the set is
        // folded in, exactly like `add_candidates` protects the addresses of one message: evicting
        // a candidate that a later iteration re-adds would drop its measured state (latency,
        // local_ip, source_verified) and re-stamp it as brand new (`Dual 2B-8`).
        let named_now: Vec<SocketAddr> = learned.iter().map(|&(a, _, _, _)| a).collect();

        for (addr, src, verified, orig_ts) in learned {
            if let Some(dst) = self.candidates.get_mut(&addr) {
                if rank(src) > rank(dst.source) {
                    dst.source = src;
                }
                if verified {
                    dst.source_verified = true;
                }
                dst.last_learned = match (dst.last_learned, orig_ts) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (a, b) => a.or(b),
                };
                continue;
            }
            if self.learned_candidate_count() >= MAX_LEARNED_CANDIDATES_PER_PEER {
                let Some(stalest) = self.stalest_evictable_learned(&named_now) else {
                    continue;
                };
                let stalest_ts = self.candidates.get(&stalest).and_then(|c| c.last_learned);
                if orig_ts <= stalest_ts {
                    continue;
                }
                self.candidates.remove(&stalest);
                self.in_flight.retain(|_, inflight| inflight.to != stalest);
                evicted.push(stalest);
            }
            self.candidates.insert(
                addr,
                Candidate {
                    source: src,
                    source_verified: verified,
                    last_learned: orig_ts,
                    ..Candidate::default()
                },
            );
        }
        evicted
    }

    /// Add unverified peer-claimed candidates from a DERP `CallMeMaybe` (`[H-07]`).
    pub fn add_call_me_maybe_candidates_at(
        &mut self,
        endpoints: impl IntoIterator<Item = SocketAddr>,
        now: Instant,
    ) -> LearnedCandidates {
        self.add_candidates(endpoints, CandidateSource::CallMeMaybe, now)
    }

    /// Set whether control has switched this node's disco heartbeat off for this peer — Go
    /// magicsock `endpoint.setHeartbeatDisabled`, called from `Conn.SetSilentDisco` and from the
    /// netmap push `endpoint.updateFromNode`.
    ///
    /// Idempotent, and it deliberately touches nothing else: turning the flag on does not clear the
    /// best path, its trust or the candidate set (Go's setter is likewise a bare assignment), and
    /// turning it off simply restores the heartbeat on the next pinger tick — the path is already
    /// trusted, so nothing has to be re-discovered either way.
    fn clear_pending_udp_rx(&mut self) {
        self.pending_udp_rx = [None; 4];
    }

    fn clear_fast_failover_state(&mut self) {
        self.unanswered_direct_tx_since = None;
        self.fast_probes_sent = 0;
        self.last_fast_probe_at = None;
        self.pending_fast_probe_txid = None;
    }

    /// Whether control's `silent-disco` heartbeat suppression is active for this peer.
    #[inline]
    pub fn is_heartbeat_disabled(&self) -> bool {
        self.heartbeat_disabled
    }

    /// Whether an outbound direct-UDP send is currently awaiting inbound confirmation.
    #[inline]
    pub fn has_unanswered_direct_tx(&self) -> bool {
        self.unanswered_direct_tx_since.is_some()
    }

    /// Whether authenticated inbound direct-UDP traffic was observed within
    /// `DIRECT_RX_FRESH_WINDOW` of `now`.
    #[inline]
    pub fn is_direct_rx_fresh(&self, now: Instant) -> bool {
        self.last_direct_rx_at
            .is_some_and(|rx| now.saturating_duration_since(rx) < DIRECT_RX_FRESH_WINDOW)
    }

    /// Record authenticated inbound direct-UDP activity at `now` and disarm any pending rapid
    /// blackhole probe sequence.
    #[inline]
    pub fn note_direct_rx(&mut self, now: Instant) {
        self.last_direct_rx_at = Some(self.last_direct_rx_at.map_or(now, |t| t.max(now)));
        self.clear_fast_failover_state();
    }

    /// Record an outbound direct-UDP send at `now`. Arms `unanswered_direct_tx_since` and returns
    /// `true` only on the leading edge when a trusted direct path exists, heartbeats are enabled,
    /// no fresh inbound direct RX was seen within `DIRECT_RX_FRESH_WINDOW`, and no unanswered-TX
    /// window is already active.
    #[inline]
    pub fn note_direct_tx(&mut self, now: Instant) -> bool {
        if self.heartbeat_disabled
            || self.unanswered_direct_tx_since.is_some()
            || self.best_addr(now).is_none()
            || self.is_direct_rx_fresh(now)
        {
            return false;
        }
        self.unanswered_direct_tx_since = Some(now);
        self.fast_probes_sent = 0;
        self.last_fast_probe_at = None;
        self.pending_fast_probe_txid = None;
        true
    }

    /// Record a rapid blackhole probe dispatched to `to` at `sent`.
    pub fn note_fast_probe_sent(&mut self, tx_id: TxId, to: SocketAddr, sent: Instant) {
        self.note_ping_sent_tracked(tx_id, to, sent, true);
        self.pending_fast_probe_txid = Some(tx_id);
    }

    fn candidate_mtu_probe_timeout(cand: &Candidate) -> Duration {
        let rtt = cand
            .quality
            .ewma_rtt()
            .or(cand.latency)
            .unwrap_or(Duration::from_millis(50));
        rtt.saturating_mul(3)
            .saturating_add(Duration::from_millis(250))
            .clamp(MTU_PROBE_MIN_TIMEOUT, PING_TIMEOUT)
    }

    /// Record outbound WireGuard data activity for MTU probe scheduling (`250ms`-throttled).
    #[inline]
    pub fn note_data_tx(&mut self, now: Instant) {
        if let Some(prev) = self.last_data_tx_at
            && now.saturating_duration_since(prev) < DATA_TX_STAMP_THROTTLE
        {
            return;
        }
        self.last_data_tx_at = Some(self.last_data_tx_at.map_or(now, |t| t.max(now)));
    }

    /// Candidate addresses due for a padded `1200 B` direct-UDP MTU probe as of `now` (`<= 2`:
    /// the trusted `best` path plus at most 1 background recovery candidate every `30s`).
    pub fn mtu_probes_due(&self, now: Instant) -> Vec<SocketAddr> {
        if self.heartbeat_disabled || !self.is_active(now) {
            return Vec::new();
        }
        let Some(data_tx) = self.last_data_tx_at else {
            return Vec::new();
        };
        let data_age = now.saturating_duration_since(data_tx);
        if data_age > SESSION_ACTIVE_TIMEOUT {
            return Vec::new();
        }

        let has_live_mtu_inflight = |addr: SocketAddr, cand: &Candidate| -> bool {
            let timeout = Self::candidate_mtu_probe_timeout(cand);
            self.in_flight.values().any(|i| {
                i.is_mtu_probe && i.to == addr && now.saturating_duration_since(i.sent) < timeout
            })
        };

        let mut out = Vec::new();
        let mut queued_unconfirmed_recovery = false;
        let trusted_best = self.best_addr(now);
        // Note: matching Go `handlePongConnLocked` asymmetric-NAT compatibility, `best_addr(now)`
        // does not require `source_verified == true`, so padded probes follow the exact same
        // trusted `best` endpoint that already receives WireGuard data packets.
        if let Some(best) = trusted_best
            && let Some(cand) = self.candidates.get(&best)
            && !has_live_mtu_inflight(best, cand)
        {
            let due = if cand.mtu_blackhole {
                let rec_ivl = cand.mtu_recovery_interval(now);
                cand.last_mtu_probe_at
                    .is_none_or(|t| now.saturating_duration_since(t) >= rec_ivl)
            } else if data_age <= MTU_ACTIVE_DATA_WINDOW {
                let interval = if cand.mtu_verified && cand.mtu_probe_failures == 0 {
                    MTU_PROBE_VERIFIED_INTERVAL
                } else {
                    MTU_PROBE_SUSPECT_INTERVAL
                };
                cand.last_mtu_probe_at
                    .is_none_or(|t| now.saturating_duration_since(t) >= interval)
            } else {
                false
            };
            if due {
                if cand.mtu_blackhole && !cand.has_fresh_recovery_progress(now) {
                    queued_unconfirmed_recovery = true;
                }
                out.push(best);
            }
        }

        // Background recovery for at most 1 demoted `mtu_blackhole` candidate per peer every
        // `30s..=300s` (with a `2s` confirming follow-up after 1 fresh passing recovery Pong) so a
        // healed primary candidate can reclaim `best` without oscillating.
        let peer_recovery_ready = !queued_unconfirmed_recovery
            && self
                .last_mtu_recovery_probe_at
                .is_none_or(|t| now.saturating_duration_since(t) >= MTU_RECOVERY_PROBE_INTERVAL);
        if let Some((&rec_addr, _)) = self
            .candidates
            .iter()
            .filter(|&(&addr, cand)| {
                if Some(addr) == trusted_best
                    || !cand.mtu_blackhole
                    || has_live_mtu_inflight(addr, cand)
                {
                    return false;
                }
                let fresh_progress = cand.has_fresh_recovery_progress(now);
                if !fresh_progress && !peer_recovery_ready {
                    return false;
                }
                let rec_ivl = cand.mtu_recovery_interval(now);
                cand.last_mtu_probe_at
                    .is_none_or(|t| now.saturating_duration_since(t) >= rec_ivl)
            })
            .min_by_key(|&(&addr, cand)| {
                (
                    !cand.has_fresh_recovery_progress(now),
                    cand.last_mtu_probe_at,
                    addr,
                )
            })
        {
            out.push(rec_addr);
        }

        out
    }

    /// Whether a due `1200 B` padded MTU probe to `addr` requires a companion `124 B` small Disco
    /// `Ping` on the same tick (needed for differential timeout proof on non-blackholed paths, not
    /// needed for background recovery probes on already-`mtu_blackhole` candidates).
    #[inline]
    pub fn needs_companion_small_ping(&self, addr: SocketAddr, _now: Instant) -> bool {
        self.candidates
            .get(&addr)
            .is_some_and(|cand| !cand.mtu_blackhole)
    }

    /// Record a padded `1200 B` MTU probe dispatched to `to` at `sent`.
    pub fn note_mtu_probe_sent(&mut self, tx_id: TxId, to: SocketAddr, sent: Instant) {
        self.prune_expired_pings(sent);
        if !self.candidates.contains_key(&to)
            || self
                .in_flight
                .values()
                .any(|i| i.is_mtu_probe && i.to == to)
        {
            return;
        }
        let mut prev_mtu_probe_at = None;
        let mut prev_peer_recovery_at = None;
        if let Some(cand) = self.candidates.get_mut(&to) {
            prev_mtu_probe_at = cand.last_mtu_probe_at;
            if prev_mtu_probe_at
                .is_some_and(|prev| sent.saturating_duration_since(prev) > REMEMBERED_QUALITY_MAX_AGE)
            {
                cand.mtu_probe_failures = 0;
            }
            if cand.mtu_recovery_successes > 0 && !cand.has_fresh_recovery_progress(sent) {
                cand.mtu_recovery_successes = 0;
                cand.last_mtu_recovery_pong_at = None;
            }
            cand.last_mtu_probe_at = Some(sent);
            if cand.mtu_blackhole && cand.mtu_recovery_successes == 0 {
                prev_peer_recovery_at = Some(self.last_mtu_recovery_probe_at);
                self.last_mtu_recovery_probe_at = Some(sent);
            }
        }
        self.in_flight.insert(
            tx_id,
            InFlight {
                to,
                sent,
                track_loss: false,
                is_mtu_probe: true,
                prev_mtu_probe_at,
                prev_peer_recovery_at,
            },
        );
    }

    /// Remove a previously recorded in-flight probe when socket emission was suppressed or failed
    /// locally before transmission.
    ///
    /// Rolls back `PeerPaths::last_mtu_recovery_probe_at` only if this exact probe updated it
    /// (`prev_peer_recovery_at == Some(_)`). When `keep_cand_cooldown_on_err` is `true` (local
    /// seal/send failure rather than `only_tcp_443` `Ok(false)`), keeps `cand.last_mtu_probe_at`
    /// stamped and resets any partial `mtu_recovery_successes` on `mtu_blackhole` candidates so
    /// persistent local `ENETUNREACH` errors neither retry every `2s` nor starve sibling recovery
    /// candidates.
    pub fn cancel_inflight_ping(&mut self, tx_id: &TxId, keep_cand_cooldown_on_err: bool) {
        if let Some(inflight) = self.in_flight.remove(tx_id)
            && inflight.is_mtu_probe
        {
            if let Some(cand) = self.candidates.get_mut(&inflight.to) {
                if keep_cand_cooldown_on_err {
                    if cand.mtu_blackhole {
                        cand.mtu_recovery_successes = 0;
                        cand.last_mtu_recovery_pong_at = None;
                    }
                } else if cand.last_mtu_probe_at == Some(inflight.sent) {
                    cand.last_mtu_probe_at = inflight.prev_mtu_probe_at;
                }
            }
            if let Some(prev_peer_rec) = inflight.prev_peer_recovery_at
                && self.last_mtu_recovery_probe_at == Some(inflight.sent)
            {
                self.last_mtu_recovery_probe_at = prev_peer_rec;
            }
        }
    }

    /// Single-lookup snapshot `(addr, local_ip, allow_gso, quality, mtu_blackhole)` of the
    /// currently trusted `best` direct path for the WireGuard TX hot path and `peek_udp_leg`.
    #[inline]
    pub(crate) fn best_tx_snapshot(
        &self,
        now: Instant,
    ) -> Option<(
        SocketAddr,
        Option<core::net::IpAddr>,
        bool,
        ProbeQuality,
        bool,
    )> {
        let best = self.best_addr(now)?;
        let cand = self.candidates.get(&best)?;
        let quality = cand
            .quality_at
            .filter(|&at| now.saturating_duration_since(at) <= REMEMBERED_QUALITY_MAX_AGE)
            .map(|_| cand.quality)
            .unwrap_or_default();
        Some((
            best,
            cand.local_ip,
            !cand.gso_disabled,
            quality,
            cand.mtu_blackhole,
        ))
    }

    /// Whether the currently trusted `best` direct path has a confirmed large-packet/MTU blackhole.
    pub fn is_best_mtu_blackholed(&self, now: Instant) -> bool {
        self.best_addr(now)
            .and_then(|best| self.candidates.get(&best))
            .is_some_and(|c| c.mtu_blackhole)
    }

    /// Whether the most recently stored `best` direct candidate (within `REMEMBERED_QUALITY_MAX_AGE`),
    /// or every remaining fresh measured candidate when `best` is absent/stale, has a confirmed
    /// large-packet/MTU blackhole.
    pub fn remembered_direct_mtu_blackholed(&self, now: Instant) -> bool {
        let fresh = |c: &Candidate| {
            c.quality_at
                .is_some_and(|at| now.saturating_duration_since(at) <= REMEMBERED_QUALITY_MAX_AGE)
                && c.quality.ewma_rtt().is_some()
        };
        if let Some(best) = self.best
            && let Some(cand) = self.candidates.get(&best)
            && fresh(cand)
        {
            return cand.mtu_blackhole;
        }
        let mut any_fresh_bh = false;
        for c in self.candidates.values().filter(|c| fresh(c)) {
            if !c.mtu_blackhole {
                return false;
            }
            any_fresh_bh = true;
        }
        any_fresh_bh
    }

    /// Consume any pending `mtu_blackhole` edge transition (`false <-> true`) for notifications.
    pub fn take_mtu_state_changed(&mut self) -> bool {
        core::mem::take(&mut self.mtu_state_changed)
    }

    /// Detect whether `best_addr(now)` transitioned from `Some` to `None` since the previous check
    /// (for example due to natural `TRUST_DURATION` expiry).
    pub fn take_trust_lapsed(&mut self, now: Instant) -> bool {
        let trusted_now = self.best_addr(now).is_some();
        let lapsed = self.was_trusted_on_last_tick && !trusted_now;
        self.was_trusted_on_last_tick = trusted_now;
        if !trusted_now {
            self.clear_fast_failover_state();
        }
        lapsed
    }

    /// Advance the RTT-adaptive rapid blackhole probe state machine as of `now`.
    pub fn step_fast_failover(&mut self, now: Instant) -> FastFailoverAction {
        let Some(tx_since) = self.unanswered_direct_tx_since else {
            return FastFailoverAction::Idle;
        };
        if self.heartbeat_disabled
            || now.saturating_duration_since(tx_since) > SESSION_ACTIVE_TIMEOUT
        {
            self.clear_fast_failover_state();
            return FastFailoverAction::Idle;
        }
        let Some(best) = self.best_addr(now) else {
            self.clear_fast_failover_state();
            return FastFailoverAction::Idle;
        };
        if self.last_direct_rx_at.is_some_and(|rx| rx >= tx_since) {
            self.clear_fast_failover_state();
            return FastFailoverAction::Idle;
        }

        let rtt = self
            .best_quality(now)
            .and_then(|q| q.ewma_rtt())
            .or_else(|| self.candidates.get(&best).and_then(|c| c.latency))
            .unwrap_or(Duration::from_millis(25));
        let min_rtt_window = rtt
            .min(PING_TIMEOUT)
            .saturating_add(Duration::from_millis(100));
        let suspect_silence = rtt
            .saturating_mul(4)
            .clamp(FAST_FAILOVER_SUSPECT_MIN, FAST_FAILOVER_SUSPECT_MAX)
            .max(min_rtt_window);
        let probe_spacing = rtt
            .saturating_mul(3)
            .clamp(FAST_FAILOVER_PROBE_MIN, FAST_FAILOVER_PROBE_MAX)
            .max(min_rtt_window);

        if self.fast_probes_sent == 0 {
            let elapsed = now.saturating_duration_since(tx_since);
            if elapsed < suspect_silence {
                return FastFailoverAction::Wait(
                    (suspect_silence - elapsed).max(Duration::from_millis(1)),
                );
            }
            self.fast_probes_sent = 1;
            self.last_fast_probe_at = Some(now);
            return FastFailoverAction::Probe {
                best,
                next_wait: probe_spacing,
                became_degraded: false,
            };
        }

        let last_probe = self.last_fast_probe_at.unwrap_or(tx_since);
        let since_probe = now.saturating_duration_since(last_probe);
        if since_probe < probe_spacing {
            return FastFailoverAction::Wait(
                (probe_spacing - since_probe).max(Duration::from_millis(1)),
            );
        }

        // Previous rapid probe went unanswered across a full RTT-scaled window (`>= 3 * ewma_rtt`,
        // `>= 200ms`): attribute its loss immediately and disarm `track_loss` on the retained
        // `in_flight` entry so a 5s prune never double-counts it while a very late pong can still
        // match and recover.
        let was_degraded = self
            .candidates
            .get(&best)
            .is_some_and(|c| c.quality.sample_count() > 0 && c.quality.is_degraded());
        if let Some(prev_tx) = self.pending_fast_probe_txid.take()
            && let Some(inflight) = self.in_flight.get_mut(&prev_tx)
            && inflight.track_loss
        {
            inflight.track_loss = false;
            if let Some(cand) = self.candidates.get_mut(&inflight.to) {
                if cand
                    .quality_at
                    .is_none_or(|at| now.saturating_duration_since(at) > REMEMBERED_QUALITY_MAX_AGE)
                {
                    cand.quality = ProbeQuality::default();
                }
                cand.quality_at = Some(now);
                cand.quality.record_loss();
            }
        }
        let now_degraded = self
            .candidates
            .get(&best)
            .is_some_and(|c| c.quality.sample_count() > 0 && c.quality.is_degraded());
        let became_degraded = !was_degraded && now_degraded;

        if self.fast_probes_sent >= FAST_FAILOVER_MAX_UNANSWERED {
            self.trust_until = None;
            self.was_trusted_on_last_tick = false;
            self.clear_fast_failover_state();
            let discovery_addrs = self.candidates_to_ping(now);
            return FastFailoverAction::ExpiredBest { discovery_addrs };
        }

        self.fast_probes_sent = self.fast_probes_sent.saturating_add(1);
        self.last_fast_probe_at = Some(now);
        FastFailoverAction::Probe {
            best,
            next_wait: probe_spacing,
            became_degraded,
        }
    }

    /// Note: any confirmed `mtu_blackhole` state is intentionally retained when `disabled` becomes
    /// `true` so `silent-disco` never pushes bulk traffic back onto a known broken-MTU path while
    /// probes are suppressed (cleared on `invalidate_best`, `invalidate_disco_path`, or once
    /// `silent-disco` is disabled and recovery probes resume).
    pub fn set_heartbeat_disabled(&mut self, disabled: bool) {
        self.heartbeat_disabled = disabled;
        if disabled {
            self.clear_fast_failover_state();
            self.in_flight.retain(|_, i| !i.is_mtu_probe);
            for cand in self.candidates.values_mut() {
                cand.mtu_probe_failures = 0;
                cand.mtu_recovery_successes = 0;
                cand.last_mtu_recovery_pong_at = None;
            }
        } else {
            self.clear_pending_udp_rx();
        }
    }

    /// Record an inbound packet from `src` for this peer — Go magicsock `endpoint.noteRecvActivity`,
    /// of which this is the `heartbeatDisabled` arm and nothing else.
    ///
    /// Ported verbatim, including its narrowness:
    ///
    /// ```go
    /// if de.heartbeatDisabled && de.bestAddr.epAddr == src {
    ///     de.trustBestAddrUntil = now.Add(trustUDPAddrDuration)
    /// }
    /// ```
    ///
    /// So: **only** when the heartbeat is disabled (with the heartbeat running, the pong it draws is
    /// what extends trust, and extending it here as well would keep a silently-dead path trusted on
    /// the strength of packets that may be in flight from before it died), and **only** for the
    /// current best address (a packet from some other candidate says nothing about the best). Note
    /// the comparison is against the *stored* best, not [`best_addr`](Self::best_addr) — Go compares
    /// `de.bestAddr` without consulting the trust window, so data arriving on a best whose trust has
    /// just lapsed re-trusts it rather than forcing a DERP round trip to rediscover a path that is
    /// demonstrably carrying traffic.
    ///
    /// Upstream marks the arm provisional ("subject to change as part of silent disco effort"),
    /// which is the reason to port it as written rather than to improve on it.
    pub fn note_recv_activity(&mut self, src: SocketAddr, now: Instant) {
        if self.heartbeat_disabled && self.best == Some(src) {
            self.trust_until = Some(now + TRUST_DURATION);
            self.was_trusted_on_last_tick = true;
            self.note_direct_rx(now);
            self.clear_pending_udp_rx();
        }
    }

    /// Whether a pre-AEAD UDP receive observation is currently awaiting WireGuard confirmation.
    #[inline]
    pub fn has_pending_udp_rx(&self) -> bool {
        self.pending_udp_rx.iter().any(Option::is_some)
    }

    /// Record the source `(address, local_ip)`/time of an inbound UDP datagram matching `best`
    /// under silent-disco WITHOUT extending `trust_until` until WireGuard AEAD verifies.
    pub fn record_pending_udp_rx(&mut self, src: SocketAddr, now: Instant) -> bool {
        self.record_pending_udp_rx_with_local_ip(src, None, now)
    }

    /// Like [`Self::record_pending_udp_rx`], binding the pending observation to canonical `local_ip`.
    pub fn record_pending_udp_rx_with_local_ip(
        &mut self,
        src: SocketAddr,
        local_ip: Option<core::net::IpAddr>,
        now: Instant,
    ) -> bool {
        if !self.heartbeat_disabled || self.best != Some(src) {
            return false;
        }
        let canon_lip = local_ip.as_ref().map(core::net::IpAddr::to_canonical);
        if let Some(cand_lip) = self.candidate_local_ip(src)
            && canon_lip != Some(cand_lip.to_canonical())
        {
            return false;
        }
        for slot in &mut self.pending_udp_rx {
            if let Some((s, lip, rx_at)) = slot
                && *s == src
                && *lip == canon_lip
            {
                *rx_at = now;
                return true;
            }
        }
        if let Some(empty) = self.pending_udp_rx.iter_mut().find(|s| s.is_none()) {
            *empty = Some((src, canon_lip, now));
            return true;
        }
        if let Some(oldest) = self
            .pending_udp_rx
            .iter_mut()
            .min_by_key(|s| s.map_or(now, |(_, _, t)| t))
        {
            *oldest = Some((src, canon_lip, now));
        }
        true
    }

    /// Lazily expire stale `pending_udp_rx` slots older than `TRUST_DURATION`, returning `true`
    /// when the final pending slot expired.
    pub fn expire_pending_udp_rx(&mut self, now: Instant) -> bool {
        let had_before = self.has_pending_udp_rx();
        for slot in &mut self.pending_udp_rx {
            if let Some((_, _, rx_at)) = *slot
                && now.saturating_duration_since(rx_at) > TRUST_DURATION
            {
                *slot = None;
            }
        }
        had_before && !self.has_pending_udp_rx()
    }

    /// Extend `trust_until` after WireGuard AEAD authenticates a direct UDP packet arriving from
    /// `confirmed_src` matching both a recorded pending slot and the stored `best`.
    pub fn confirm_pending_udp_rx(&mut self, confirmed_src: SocketAddr, now: Instant) -> bool {
        self.confirm_pending_udp_rx_with_local_ip(confirmed_src, None, now)
    }

    /// Like [`Self::confirm_pending_udp_rx`], requiring matching canonical `local_ip` (`Dual 2A #3`).
    pub fn confirm_pending_udp_rx_with_local_ip(
        &mut self,
        confirmed_src: SocketAddr,
        confirmed_local_ip: Option<core::net::IpAddr>,
        now: Instant,
    ) -> bool {
        if !self.heartbeat_disabled {
            let had = self.has_pending_udp_rx();
            self.clear_pending_udp_rx();
            return had;
        }
        let _ = self.expire_pending_udp_rx(now);
        let canon_clip = confirmed_local_ip
            .as_ref()
            .map(core::net::IpAddr::to_canonical);
        let cand_ok = match (self.candidate_local_ip(confirmed_src), canon_clip) {
            (Some(cand_lip), Some(clip)) => cand_lip.to_canonical() == clip,
            (Some(_), None) => false,
            (None, _) => true,
        };
        if self.best == Some(confirmed_src)
            && cand_ok
            && self
                .pending_udp_rx
                .iter()
                .flatten()
                .any(|&(src, pending_lip, _)| src == confirmed_src && pending_lip == canon_clip)
        {
            self.trust_until = Some(now + TRUST_DURATION);
            self.was_trusted_on_last_tick = true;
            self.note_direct_rx(now);
            self.clear_pending_udp_rx();
            return true;
        }
        false
    }

    /// Record traffic with this peer, or an explicit ping to it — Go magicsock
    /// `endpoint.noteTxActivityExtTriggerLocked`, which stamps `lastSendExt` and arms the
    /// heartbeat.
    ///
    /// Returns `true` when the peer was idle until now (never active, or quiet for longer than
    /// [`SESSION_ACTIVE_TIMEOUT`]). The caller then starts discovery straight away rather than on
    /// the next pinger tick, as Go's `endpoint.send` does when it has no trusted direct path.
    pub fn note_active(&mut self, now: Instant) -> bool {
        let was_active = self.is_active(now);
        if !was_active {
            self.active_since = Some(now);
        }
        self.last_active = Some(self.last_active.map_or(now, |t| t.max(now)));
        !was_active
    }

    /// Whether this peer has had traffic within [`SESSION_ACTIVE_TIMEOUT`] — the condition Go's
    /// `endpoint.heartbeat` checks before it pings anything (`endpoint.go`).
    pub fn is_active(&self, now: Instant) -> bool {
        self.last_active
            .is_some_and(|t| now.saturating_duration_since(t) <= SESSION_ACTIVE_TIMEOUT)
    }

    /// Elapsed duration since this peer transitioned from idle to active in the current session,
    /// or `None` when the peer is currently idle.
    pub fn active_duration(&self, now: Instant) -> Option<Duration> {
        if !self.is_active(now) {
            return None;
        }
        let start = self.active_since.or(self.last_active)?;
        Some(now.saturating_duration_since(start))
    }

    /// Whether at least one direct candidate endpoint is known for this peer.
    pub fn has_candidates(&self) -> bool {
        !self.candidates.is_empty()
    }

    /// Whether `addr` is currently tracked in this peer's direct candidate set.
    pub fn has_candidate(&self, addr: SocketAddr) -> bool {
        self.candidates.contains_key(&addr)
    }

    /// Whether `addr` is tracked as a `Pong`-confirmed direct UDP candidate (`CandidateSource::Learned`).
    pub fn has_learned_candidate(&self, addr: SocketAddr) -> bool {
        self.candidates
            .get(&addr)
            .is_some_and(|c| c.source == CandidateSource::Learned)
    }

    /// Whether `addr` has been return-verified by an exact-source solicited `Pong`.
    pub fn has_return_verified_candidate(&self, addr: SocketAddr) -> bool {
        self.candidates
            .get(&addr)
            .is_some_and(|c| c.source_verified)
    }

    /// Whether `addr` is backed by authenticated direct disco proof (`InboundPing` or an
    /// exact-`Pong`-verified candidate), excluding unverified `Netmap` and `CallMeMaybe` claims.
    pub fn has_authenticated_disco_candidate(&self, addr: SocketAddr) -> bool {
        self.candidates
            .get(&addr)
            .is_some_and(|c| c.source_verified || c.source == CandidateSource::InboundPing)
    }

    /// Whether `addr` is tracked as an authoritative control-plane netmap candidate (`[M-13]`).
    pub fn has_netmap_candidate(&self, addr: SocketAddr) -> bool {
        self.candidates
            .get(&addr)
            .is_some_and(|c| c.source == CandidateSource::Netmap)
    }

    /// Whether `addr` is backed by control-plane netmap authority OR a `Pong`-confirmed direct UDP
    /// path (excluding unverified `CallMeMaybe` and `InboundPing` claims, `[H-06]`, `[M-04]`).
    pub fn has_verified_or_netmap_candidate(&self, addr: SocketAddr) -> bool {
        self.candidates
            .get(&addr)
            .is_some_and(|c| matches!(c.source, CandidateSource::Netmap | CandidateSource::Learned))
    }

    /// Whether `addr` is both the current `best_addr` AND backed by exact-source `Pong` return
    /// verification (never an unverified `Netmap` candidate after a cross-source `Pong`).
    pub fn has_verified_best_addr(&self, addr: SocketAddr, now: Instant) -> bool {
        self.best_addr(now) == Some(addr) && self.has_return_verified_candidate(addr)
    }

    /// Whether `ip` (canonicalized) matches any control-plane netmap or `Pong`-confirmed direct UDP
    /// candidate for this peer (excluding unverified `CallMeMaybe` and `InboundPing`, `[H-06]`, `[M-04]`).
    pub fn has_verified_or_netmap_ip(&self, ip: std::net::IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.candidates.iter().any(|(addr, c)| {
            matches!(c.source, CandidateSource::Netmap | CandidateSource::Learned)
                && addr.ip().to_canonical() == ip
        })
    }

    /// Resolve the destination `SocketAddr` of an in-flight probe matching `tx_id`, if any.
    pub fn in_flight_target(&self, tx_id: &TxId) -> Option<SocketAddr> {
        self.in_flight.get(tx_id).map(|i| i.to)
    }

    /// The candidates the periodic pinger should ping now: Go magicsock's `endpoint.heartbeat`.
    ///
    /// Nothing while the peer is idle ([`is_active`](Self::is_active)): Go stops heartbeating a
    /// session once it has been quiet for [`SESSION_ACTIVE_TIMEOUT`], so neither the best path nor
    /// any other candidate is pinged, and the best path's trust lapses until traffic resumes.
    /// Otherwise the best-path refresh gate ([`needs_refresh`](Self::needs_refresh)) and Go's
    /// discovery cadence ([`candidates_to_ping`](Self::candidates_to_ping)) apply as before.
    ///
    /// Event-driven pings do not come through here and are not gated on activity: an inbound
    /// `CallMeMaybe` ([`force_ping_sweep`](Self::force_ping_sweep)) pings an idle peer too, as Go's
    /// `handleCallMeMaybe` does.
    pub fn pings_due(&mut self, now: Instant) -> Vec<SocketAddr> {
        if !self.is_active(now) || !self.needs_refresh(now) {
            return Vec::new();
        }
        self.candidates_to_ping(now)
    }

    /// Clear per-candidate discovery ping cooldowns so the next pinger tick probes direct
    /// candidates immediately (e.g. after leaving `PathPolicy::RelayOnly`).
    pub fn reset_ping_floors(&mut self) {
        self.last_full_ping = None;
        for cand in self.candidates.values_mut() {
            cand.last_ping = None;
        }
    }

    /// Drop the confirmed best path and its trust, **keeping the candidate set**. Used on a socket
    /// rebind (`MagicSock::rebind`): the local NAT mapping changed, so any previously-confirmed
    /// direct `best` is stale and must be re-validated by a fresh pong — but the candidate endpoints
    /// (where the peer *might* be reachable) are still valid and should be re-probed, not forgotten.
    /// The peer fails closed back to DERP (best `None`) until a candidate re-confirms over the new
    /// socket. Mirrors Go magicsock's `resetEndpointStates` on rebind (clears best-addr, keeps
    /// candidates), the in-flight probes are also cleared since they were sent from the old socket.
    pub fn invalidate_best(&mut self) -> bool {
        let had_active = self.best.is_some() || self.was_trusted_on_last_tick;
        self.best = None;
        self.best_source_verified = false;
        self.trust_until = None;
        self.was_trusted_on_last_tick = false;
        self.confirmed_by = None;
        self.best_confirmed_at = None;
        self.clear_pending_udp_rx();
        self.clear_fast_failover_state();
        self.last_mtu_recovery_probe_at = None;
        self.mtu_state_changed = false;
        self.in_flight.clear();
        for cand in self.candidates.values_mut() {
            cand.local_ip = None;
            cand.gso_disabled = false;
            cand.mtu_verified = false;
            cand.mtu_blackhole = false;
            cand.mtu_probe_failures = 0;
            cand.mtu_recovery_successes = 0;
            cand.last_mtu_recovery_pong_at = None;
            cand.mtu_blackhole_episodes = 0;
            cand.mtu_verified_streak = 0;
            cand.last_mtu_probe_at = None;
            cand.last_small_pong_sent_at = None;
        }
        had_active
    }

    /// Invalidate the *disco path* for this peer after its active disco key changed, **keeping the
    /// best address** — Go magicsock `endpoint.changedActiveDiscoLocked`
    /// (`wgengine/magicsock/endpoint.go`), which every disco-key transition funnels through:
    /// control-side (`endpoint.updateFromNode`), TSMP-side (`Conn.HandleDiscoKeyAdvertisement`) and
    /// on an active-slot switch (`endpoint.checkAndUpdateDiscoKey`).
    ///
    /// Everything this peer's path state records was established by disco frames sealed under the
    /// key the peer has just stopped using: the pong that confirmed `best`, the measured latencies,
    /// and the pings still awaiting an answer. None of it says anything about the key the peer uses
    /// now, so all of it is reset:
    ///
    /// - `trust_until` is dropped (Go `trustBestAddrUntil = 0`), so [`best_addr`](Self::best_addr)
    ///   reports no trusted direct path and the peer relays over DERP until a fresh pong lands;
    /// - in-flight probes are dropped — their tx ids were sent to the old key, and a matching pong
    ///   must not re-confirm a path across the rotation;
    /// - each candidate's measured `latency` is cleared so diagnostics contain no
    ///   pre-rotation RTTs. Go retains its latency history, but both implementations select
    ///   only the address that just ponged and promote it unconditionally when best is untrusted;
    /// - each candidate's `last_ping` and `last_full_ping` are cleared, so the re-probe is a full
    ///   sweep of every candidate instead of one that waits out the `DISCO_PING_INTERVAL` floor —
    ///   whether it is the caller's immediate sweep or the next pinger tick behind it (Go's
    ///   `invalidateDiscoPathLocked`, whose point is to re-discover the path now rather than coast
    ///   until trust lapses on its own).
    ///
    /// Each candidate's `last_learned` stamp is kept, as Go keeps `lastGotPing`: it records when
    /// the peer named the address, not a measurement, and it decides which learned candidate a
    /// full set evicts.
    ///
    /// `best` itself and the candidate set are deliberately **kept**, which is the whole shape of
    /// the upstream call: "keep bestAddr so that we can still send data while we find a new path".
    /// The addresses are still where the peer is believed to live — control advertised them, or the
    /// peer itself did over an authenticated `CallMeMaybe` — and a disco-key rotation is no evidence
    /// against them. Note the fork-local limit: [`best_addr`](Self::best_addr) gates on trust, so
    /// this node does not keep *sending* to the retained best the way Go's `addrForSendLocked`
    /// dual-sends to an untrusted `bestAddr`; here the retained address is what the immediate
    /// re-probe targets, and traffic rides DERP for the one round trip it takes to re-confirm.
    /// (One round trip, not one pinger tick: the caller that invalidates,
    /// `MagicSock::changed_active_disco`, reports that it did so and `ts_runtime::direct` re-probes
    /// the peer straight away. Dual-sending is not open to this tree at all — the dataplane routes
    /// each peer through exactly one underlay transport — so a prompt re-confirmation is the whole
    /// of what the retention can buy on the data path.)
    ///
    /// Keeping `best` is not bookkeeping, either: [`note_recv_activity`](Self::note_recv_activity)
    /// compares inbound data against the *stored* best, so under control's `silent-disco` attribute
    /// a peer that is carrying traffic re-trusts its path across the rotation with no pong at all.
    /// Clear `best` here and that arm goes dead: the `sock.rs` test
    /// `inbound_data_re_trusts_the_best_path_under_silent_disco` builds its starting state by
    /// calling this very function, and asserts the retained best is what the data re-trusts.
    ///
    /// Contrast [`invalidate_best`](Self::invalidate_best), the rebind case: there the *local* NAT
    /// mapping changed, so the best address is stale as an address and is cleared outright.
    pub fn invalidate_disco_path(&mut self) {
        self.trust_until = None;
        self.was_trusted_on_last_tick = false;
        self.confirmed_by = None;
        self.best_confirmed_at = None;
        self.best_source_verified = false;
        self.clear_pending_udp_rx();
        self.clear_fast_failover_state();
        self.last_mtu_recovery_probe_at = None;
        self.mtu_state_changed = false;
        self.in_flight.clear();
        self.last_full_ping = None;
        for cand in self.candidates.values_mut() {
            // Keep where the candidate came from (downgrading `Learned` to `InboundPing` so
            // invalidated paths require fresh exact-source `Pong` verification) and when the
            // peer last named it; every measurement is pre-rotation.
            let source = match cand.source {
                CandidateSource::Learned => CandidateSource::InboundPing,
                other => other,
            };
            *cand = Candidate {
                source,
                last_learned: cand.last_learned,
                ..Candidate::default()
            };
        }
    }

    /// Reconcile the netmap-advertised candidate set to exactly `endpoints`.
    ///
    /// Netmap candidates absent from `endpoints` are removed (control revoked them); endpoints
    /// not yet known are added as netmap candidates. Learned candidates (inbound-ping sources,
    /// CallMeMaybe) are left untouched. If the current best address is pruned, the best path and
    /// its trust are cleared so the peer fails closed back to DERP until a surviving candidate
    /// re-confirms.
    ///
    /// Returns the set of addresses removed, so the socket can prune its reverse `addr -> disco`
    /// attribution map.
    pub fn reconcile_netmap_candidates(
        &mut self,
        endpoints: impl IntoIterator<Item = SocketAddr>,
    ) -> Vec<SocketAddr> {
        let mut wanted: Vec<SocketAddr> = endpoints.into_iter().collect();
        wanted.sort_unstable();
        wanted.dedup();
        let wanted_set: HashSet<SocketAddr> = wanted.iter().copied().collect();

        let mut removed = Vec::new();
        self.candidates.retain(|addr, cand| {
            let keep = cand.source != CandidateSource::Netmap || wanted_set.contains(addr);
            if !keep {
                removed.push(*addr);
            }
            keep
        });

        // Existing netmap entries that remain already occupy slots. Promote learned entries and
        // add new endpoints only while the control-authoritative cap has room; never let a
        // reconcile grow the netmap set past `MAX_NETMAP_CANDIDATES_PER_PEER`.
        let mut netmap_count = self.netmap_candidate_count();
        for ep in wanted {
            if let Some(cand) = self.candidates.get_mut(&ep) {
                if cand.source != CandidateSource::Netmap
                    && netmap_count < MAX_NETMAP_CANDIDATES_PER_PEER
                {
                    cand.source = CandidateSource::Netmap;
                    netmap_count += 1;
                }
                continue;
            }
            if netmap_count >= MAX_NETMAP_CANDIDATES_PER_PEER {
                tracing::debug!(
                    %ep,
                    "dropping netmap candidate during reconcile: peer at MAX_NETMAP_CANDIDATES_PER_PEER"
                );
                continue;
            }
            let cand = self.candidates.entry(ep).or_default();
            cand.source = CandidateSource::Netmap;
            netmap_count += 1;
        }

        if let Some(best) = self.best
            && !self.candidates.contains_key(&best)
        {
            self.best = None;
            self.best_source_verified = false;
            self.trust_until = None;
            self.was_trusted_on_last_tick = false;
            self.confirmed_by = None;
            self.best_confirmed_at = None;
            self.last_mtu_recovery_probe_at = None;
            self.clear_pending_udp_rx();
            self.clear_fast_failover_state();
        }

        // Drop any in-flight pings aimed at removed addresses so a late pong can't resurrect a
        // pruned path.
        let candidates = &self.candidates;
        self.in_flight
            .retain(|_, inflight| candidates.contains_key(&inflight.to));

        removed
    }

    /// All candidate endpoints currently known, for sending disco pings.
    pub fn candidate_addrs(&self) -> Vec<SocketAddr> {
        self.candidates.keys().copied().collect()
    }

    /// Snapshot every known direct UDP candidate endpoint for `keel path` diagnostics, ordered
    /// with the currently trusted `best` first, then lowest virtual score, then socket address.
    pub fn direct_candidates_diag(&self, now: Instant) -> Vec<DirectCandidateDiag> {
        let trusted_best = self.best_addr(now);
        let mut out: Vec<DirectCandidateDiag> = self
            .candidates
            .iter()
            .map(|(&addr, c)| {
                let source = match c.source {
                    CandidateSource::Netmap => "netmap",
                    CandidateSource::Learned => "learned",
                    CandidateSource::InboundPing => "inbound_ping",
                    CandidateSource::CallMeMaybe => "callmemaybe",
                };
                let fresh = c.quality_at.is_some_and(|at| {
                    now.saturating_duration_since(at) <= REMEMBERED_QUALITY_MAX_AGE
                });
                let score = fresh
                    .then(|| {
                        c.quality
                            .effective_score_ms(crate::quality::DEFAULT_DIRECT_COST_PERMILLE, 0)
                    })
                    .flatten();
                DirectCandidateDiag {
                    addr,
                    source,
                    local_ip: c.local_ip,
                    is_best_trusted: trusted_best == Some(addr),
                    last_rtt: c.latency,
                    ewma_rtt: c.quality.ewma_rtt(),
                    loss_pct: c.quality.loss_pct(),
                    sample_count: c.quality.sample_count(),
                    effective_score_ms: score,
                    is_degraded: fresh && c.quality.sample_count() > 0 && c.quality.is_degraded(),
                    gso_disabled: c.gso_disabled,
                    mtu_verified: c.mtu_verified && !c.mtu_blackhole,
                    mtu_blackhole: c.mtu_blackhole,
                }
            })
            .collect();
        out.sort_by_key(|d| {
            (
                !d.is_best_trusted,
                d.effective_score_ms.unwrap_or(u64::MAX),
                d.addr,
            )
        });
        out
    }

    /// Whether to run a *full discovery sweep* of every candidate this cycle, mirroring Go magicsock
    /// `wantFullPingLocked` (`endpoint.go`) as a strict precedence ladder. Read-only; the caller
    /// ([`candidates_to_ping`](Self::candidates_to_ping)) stamps `last_full_ping` when this returns
    /// true.
    ///
    /// Go's ladder, in order (the first matching rung decides):
    /// 1. no trusted direct best → **full** (Go `!bestAddr.isDirect()`; also Go's separate
    ///    `now.After(trustBestAddrUntil)` rung — both collapse here because [`best_addr`] already
    ///    returns `None` once trust lapses);
    /// 2. `last_full_ping` never stamped → **full** (Go `lastFullPing.IsZero()`: the first cycle is
    ///    always a full sweep, even with a good-enough best);
    /// 3. best latency ≤ `GOOD_ENOUGH_LATENCY` → **quiet** (Go short-circuits here and *never*
    ///    consults the upgrade interval for a good-enough path — a ≤5ms best is left alone until
    ///    trust lapses or its latency rises);
    /// 4. best is working-but-mediocre (> good-enough) and the last full sweep was ≥
    ///    `UPGRADE_UDP_DIRECT_INTERVAL` ago → **full** (periodically look for a better path);
    /// 5. otherwise → **quiet**.
    fn want_full_ping(&self, now: Instant) -> bool {
        // Rung 1: no trusted direct best (no path yet, or trust expired).
        let Some(best) = self.best_addr(now) else {
            return true;
        };
        // Rung 2: first sweep (Go `lastFullPing.IsZero()`) — checked before good-enough.
        let Some(last_full) = self.last_full_ping else {
            return true;
        };
        // If the current `best` is confirmed MTU-blackholed, un-quiet discovery so alternate
        // non-blackholed candidates (e.g. IPv4 alongside broken-MTU IPv6) are probed promptly.
        if self.candidates.get(&best).is_some_and(|c| c.mtu_blackhole) {
            return true;
        }
        // Rung 3: a good-enough best quiets discovery indefinitely (Go returns false here and
        // short-circuits — the upgrade interval in rung 4 is unreachable for a ≤5ms path). Resolve
        // the latency through the map rather than assume, so a future change to `best` selection
        // can't silently desync; a (impossible) latency-less best falls through to rung 4, the safe
        // direction (more probing, not less).
        let best_latency = self.candidates.get(&best).and_then(|c| c.latency);
        if best_latency.is_some_and(|l| l <= GOOD_ENOUGH_LATENCY) {
            return false;
        }
        // Rung 4: mediocre best — re-probe every UPGRADE_UDP_DIRECT_INTERVAL to find a better path.
        now.saturating_duration_since(last_full) >= UPGRADE_UDP_DIRECT_INTERVAL
    }

    /// The candidate endpoints to disco-ping this cycle, applying Go magicsock's cadence so the
    /// on-wire ping rate matches a stock client instead of pinging every candidate every 2s tick.
    /// `now` is the pinger tick instant. The caller should already have checked
    /// [`needs_refresh`](Self::needs_refresh); this decides *which* candidates.
    ///
    /// **Decision-and-mark:** when it commits to a full sweep (`want_full_ping`)
    /// it stamps `last_full_ping`, mirroring Go `sendDiscoPingsLocked` setting `lastFullPing = now` on
    /// entry. Call it exactly once per pinger tick (a second call in the same tick would advance the
    /// upgrade clock). The stamp tracks sweep *intent*, not emission — like Go it is set even if every
    /// non-best candidate is then floored and the returned set is best-only or empty.
    ///
    /// Three rules combine; the best path is never throttled, so an active path cannot go dark:
    /// - The confirmed **best** is ALWAYS pinged (un-floored). Go pings the best via a *separate*
    ///   un-floored `pingHeartbeat` in `heartbeat` (`endpoint.go`), independent of `wantFullPingLocked`
    ///   and of the per-candidate floor that `sendDiscoPingsLocked` applies uniformly to all
    ///   candidates; this method folds that into one place via the explicit best-exemption. Flooring
    ///   the best would risk the path going dark (see `DISCO_PING_INTERVAL`).
    /// - On a **quiet** cycle (good-enough best, no full sweep due) non-best candidates are skipped —
    ///   EXCEPT a candidate never yet pinged (`last_ping == None`), which gets one prompt probe. Go
    ///   pings a freshly-learned endpoint immediately via the event-driven `CallMeMaybe`
    ///   `sendDiscoPingsLocked`; this fork pings only on the periodic path, so the never-pinged
    ///   exemption stands in for that trigger and keeps a new (possibly better) candidate from being
    ///   starved while a good-enough best holds.
    /// - On a **full** cycle every non-best candidate is eligible but skipped if pinged within
    ///   `DISCO_PING_INTERVAL` (the 5s discovery floor). A never-pinged candidate has no `last_ping`,
    ///   so it is never floored — it is always probed promptly.
    ///
    /// **Silent disco** ([`heartbeat_disabled`](Self::set_heartbeat_disabled)) removes the first of
    /// those three rules and only the first: the best loses its exemption and is treated as an
    /// ordinary candidate, floored and quieted like any other. That is the whole suppression, and it
    /// is where it belongs — the exemption is this fork's fold of Go's separate `pingHeartbeat`, so
    /// dropping it is Go's `heartbeat` early return. Go keeps its *discovery* pings under the flag
    /// too (`sendDiscoPingsLocked` is still reachable when trust lapses), which is why the other two
    /// rules are untouched; in practice they go quiet as well, because
    /// [`note_recv_activity`](Self::note_recv_activity) keeps an active path trusted and the
    /// caller's [`needs_refresh`](Self::needs_refresh) gate then never lets this method run.
    pub fn candidates_to_ping(&mut self, now: Instant) -> Vec<SocketAddr> {
        // Silent disco: no heartbeat, so there is no exempt best this cycle.
        let best = (!self.heartbeat_disabled)
            .then(|| self.best_addr(now))
            .flatten();
        let full_sweep = self.want_full_ping(now);
        if full_sweep {
            self.last_full_ping = Some(now);
        }

        let mut out = Vec::new();
        for (addr, cand) in &self.candidates {
            if Some(*addr) == best {
                // The confirmed best is the heartbeat refresh — always pinged, never floored.
                out.push(*addr);
                continue;
            }
            let never_pinged = cand.last_ping.is_none();
            if !full_sweep && !never_pinged {
                // Quieted by a good-enough best: skip non-best candidates we've already probed.
                continue;
            }
            // Honor the per-candidate 5s floor (a never-pinged candidate has no `last_ping`, so it
            // is never floored and is always probed promptly).
            let floored = cand
                .last_ping
                .is_some_and(|t| now.saturating_duration_since(t) < DISCO_PING_INTERVAL);
            if !floored {
                out.push(*addr);
            }
        }
        out
    }

    /// Force an immediate discovery sweep of **every** candidate, bypassing the per-candidate
    /// `DISCO_PING_INTERVAL` floor, and return the addresses to ping now.
    ///
    /// This is the event-driven counterpart to [`candidates_to_ping`](Self::candidates_to_ping)'s
    /// periodic gating. It mirrors Go magicsock `endpoint.handleCallMeMaybe`, which on receipt of a
    /// `CallMeMaybe` zeroes `st.lastPing` for every endpoint and then calls `sendDiscoPingsLocked`
    /// "to force sendPingsLocked to send new ones, even if it's been less than 5 seconds ago"
    /// (`endpoint.go`). A `CallMeMaybe` is the peer's explicit "I just opened my firewall, ping me
    /// now" signal, so the 5s discovery floor (which exists only to bound the *unsolicited*
    /// periodic probe rate) must not delay the hole-punch.
    ///
    /// Stamps `last_full_ping = now` — this *is* a full sweep, matching Go's unconditional
    /// `de.lastFullPing = now` at the top of `sendDiscoPingsLocked`, which arms the
    /// `GOOD_ENOUGH_LATENCY` quiet-down / `UPGRADE_UDP_DIRECT_INTERVAL` re-probe schedule. The
    /// caller stamps each returned address via [`note_ping_sent`](Self::note_ping_sent) as it sends,
    /// so the per-candidate floor is re-established from this send (a periodic
    /// [`candidates_to_ping`](Self::candidates_to_ping) in the same window will then correctly skip
    /// them rather than double-ping).
    ///
    /// Mechanism note: Go zeroes each `st.lastPing` and lets `sendDiscoPingsLocked` re-send (the
    /// `!st.lastPing.IsZero()` floor check is bypassed because the value is now zero); this fork
    /// instead enumerates every candidate here and floors via the caller's `note_ping_sent` stamp.
    /// The on-wire effect is identical: one ping per candidate now, with the 5s floor restarting
    /// from this send. Note this is deliberately **not** coalesced across repeated `CallMeMaybe`s —
    /// that, too, is Go-faithful: Go re-zeroes `lastPing` on *every* `handleCallMeMaybe`, so each
    /// `CallMeMaybe` re-pings the full candidate set with no per-event rate limit (the
    /// `DISCO_PING_INTERVAL` floor exists only to pace the *unsolicited* periodic prober, and an
    /// explicit "ping me now" solicitation is exactly the case it yields to). The fan-out is bounded
    /// by `MAX_LEARNED_CANDIDATES_PER_PEER` and the sender's netmap-membership gate; the pings are
    /// self-targeted (the soliciting peer's own advertised, sanitized endpoints), never a reflector.
    pub fn force_ping_sweep(&mut self, now: Instant) -> Vec<SocketAddr> {
        self.last_full_ping = Some(now);
        let mut candidates: Vec<SocketAddr> = self.candidates.keys().copied().collect();
        candidates.sort_unstable();
        candidates.sort_by_key(|addr| {
            (
                self.best != Some(*addr),
                self.candidates.get(addr).and_then(|c| c.last_ping),
                *addr,
            )
        });
        candidates.truncate(MAX_FORCE_PING_SWEEP);
        candidates
    }

    /// Record that we sent a ping with `tx_id` to `to` at time `sent`.
    ///
    /// First prunes any in-flight probe older than `PING_TIMEOUT` (presumed lost — its pong will
    /// never arrive, or arrived from the wrong source and was dropped). Without this the map grows
    /// unbounded for a peer whose candidates never pong: it would gain an entry per candidate every
    /// ping cycle, forever. A genuinely-late pong for a pruned tx_id is simply treated as
    /// unsolicited (`note_pong` returns `None`), which is correct — we've already given up on it.
    pub fn note_ping_sent(&mut self, tx_id: TxId, to: SocketAddr, sent: Instant) {
        self.note_ping_sent_tracked(tx_id, to, sent, true);
    }

    /// Record an outbound disco ping, optionally suppressing loss attribution (used for secondary
    /// `inactive_disco` fallback probes so an unused secondary key does not count as path loss).
    pub fn note_ping_sent_tracked(
        &mut self,
        tx_id: TxId,
        to: SocketAddr,
        sent: Instant,
        track_loss: bool,
    ) {
        self.prune_expired_pings(sent);
        self.in_flight.insert(
            tx_id,
            InFlight {
                to,
                sent,
                track_loss,
                is_mtu_probe: false,
                prev_mtu_probe_at: None,
                prev_peer_recovery_at: None,
            },
        );
        // Stamp the candidate's last-ping time so the per-candidate `DISCO_PING_INTERVAL` discovery
        // floor measures from send (matching Go's `st.lastPing = now`). Only update an existing
        // candidate: implicitly creating one bypassed `MAX_LEARNED_CANDIDATES_PER_PEER` from the
        // contested relay-ping path (2B-2).
        if let Some(cand) = self.candidates.get_mut(&to) {
            cand.last_ping = Some(sent);
        }
    }

    /// Prune expired in-flight probes (`PING_TIMEOUT` for small probes; RTT-adaptive
    /// `candidate_mtu_probe_timeout` for padded `1200 B` MTU probes) and attribute losses.
    pub fn prune_expired_pings(&mut self, now: Instant) {
        let candidates = &mut self.candidates;
        let mtu_state_changed = &mut self.mtu_state_changed;
        // Phase 1: prune expired non-MTU small probes first so `cand.quality.loss_pct()` is
        // deterministically up-to-date regardless of `HashMap` SipHash bucket order (`[A4-I2]`).
        self.in_flight.retain(|_, inflight| {
            if inflight.is_mtu_probe {
                return true;
            }
            let alive = now.saturating_duration_since(inflight.sent) < PING_TIMEOUT;
            if !alive
                && inflight.track_loss
                && let Some(cand) = candidates.get_mut(&inflight.to)
            {
                if cand
                    .quality_at
                    .is_none_or(|at| now.saturating_duration_since(at) > REMEMBERED_QUALITY_MAX_AGE)
                {
                    cand.quality = ProbeQuality::default();
                }
                cand.quality_at = Some(now);
                cand.quality.record_loss();
            }
            alive
        });
        // Phase 2: evaluate expired padded MTU probes against the updated small-probe quality.
        self.in_flight.retain(|_, inflight| {
            if !inflight.is_mtu_probe {
                return true;
            }
            let timeout = candidates
                .get(&inflight.to)
                .map_or(MTU_PROBE_MIN_TIMEOUT, Self::candidate_mtu_probe_timeout);
            let alive = now.saturating_duration_since(inflight.sent) < timeout;
            if !alive
                && let Some(cand) = candidates.get_mut(&inflight.to)
            {
                let not_suspended =
                    now.saturating_duration_since(inflight.sent) <= REMEMBERED_QUALITY_MAX_AGE;
                if cand.mtu_blackhole {
                    if cand.mtu_recovery_successes > 0 {
                        cand.mtu_recovery_successes = 0;
                        cand.last_mtu_recovery_pong_at = None;
                        if not_suspended {
                            cand.mtu_blackhole_episodes =
                                cand.mtu_blackhole_episodes.saturating_add(1).min(8);
                        }
                    }
                } else {
                    let small_ok = not_suspended
                        && cand
                            .last_small_pong_sent_at
                            .is_some_and(|small_sent| small_sent >= inflight.sent)
                        && cand.quality.loss_pct() <= MTU_DIFFERENTIAL_MAX_SMALL_LOSS_PCT;
                    if small_ok {
                        cand.mtu_verified_streak = 0;
                        cand.mtu_probe_failures = cand.mtu_probe_failures.saturating_add(1);
                        if cand.mtu_probe_failures >= MTU_BLACKHOLE_THRESHOLD {
                            cand.mtu_blackhole = true;
                            cand.mtu_verified = false;
                            cand.mtu_recovery_successes = 0;
                            cand.last_mtu_recovery_pong_at = None;
                            cand.mtu_blackhole_episodes =
                                cand.mtu_blackhole_episodes.saturating_add(1).min(8);
                            *mtu_state_changed = true;
                            crate::metrics::metrics().mtu_blackhole_detected.inc();
                        }
                    } else {
                        cand.mtu_probe_failures = 0;
                    }
                }
            }
            alive
        });
    }

    /// Record a pong for `tx_id` received from `from`. Returns the measured latency if the tx id
    /// was in flight (a matching, single-use transaction id).
    ///
    /// We confirm the address we **pinged** (`to`), never the pong's UDP source `from` — mirroring
    /// Go magicsock `handlePongConnLocked`, which promotes the pinged `sentPing.to` and uses the
    /// pong source only for logging / peer-attribution, not path selection. The anti-spoof
    /// primitives are the disco-key seal (the frame is opened with an authenticated peer's shared
    /// key before this is reached) plus the single-use 96-bit `tx_id` (consumed on use → no replay);
    /// a source match adds nothing over them, since `best_addr` is keyed on `to` (a candidate *we*
    /// selected from the netmap / CallMeMaybe), not on `from`. Requiring `to == from` would instead
    /// drop legitimate cross-mapping pongs — our own hard-NAT `Stun4LocalPort` guess (the peer
    /// replies from its real mapped port, not the local port we targeted) and asymmetric-NAT reply
    /// routing — forcing those peers onto DERP where Go connects directly. So accept any source for a
    /// matched tx_id and confirm the pinged path. (See tsr-ugm.) Updates the pinged candidate's
    /// latency and recomputes the best address.
    pub fn note_pong(&mut self, tx_id: TxId, from: SocketAddr, now: Instant) -> Option<Duration> {
        // `from` is intentionally not used for path selection (see the doc above): a matched tx_id
        // confirms the address we pinged. Kept in the signature for the caller's recv path, and so
        // the deliberate non-use is documented at the boundary rather than silently dropped.
        let _ = from;
        let InFlight {
            to,
            sent,
            is_mtu_probe,
            ..
        } = self.in_flight.remove(&tx_id)?;
        let latency = now.saturating_duration_since(sent);
        let source_matches =
            (from.ip().to_canonical(), from.port()) == (to.ip().to_canonical(), to.port());
        // A contested inbound ping can be answered before its source is in our netmap candidate
        // set. Only a source-verified pong may materialize that candidate, and it goes through
        // `add_candidates` so the learned-candidate bound still applies (RT2 contested pong).
        if source_matches && !self.candidates.contains_key(&to) {
            drop(self.add_candidates([to], CandidateSource::InboundPing, now));
        }
        if let Some(cand) = self.candidates.get_mut(&to) {
            if source_matches {
                cand.source_verified = true;
                if matches!(
                    cand.source,
                    CandidateSource::CallMeMaybe | CandidateSource::InboundPing
                ) {
                    cand.source = CandidateSource::Learned;
                }
            }
            let mut count_direct_rx = true;
            if is_mtu_probe {
                let was_blackholed = cand.mtu_blackhole;
                let quality_stale = cand
                    .quality_at
                    .is_none_or(|at| now.saturating_duration_since(at) > REMEMBERED_QUALITY_MAX_AGE);
                cand.mtu_probe_failures = 0;
                if was_blackholed {
                    cand.latency = Some(latency);
                    if quality_stale || cand.quality.sample_count() == 0 {
                        cand.quality = ProbeQuality::default();
                        cand.quality.record_pong(latency);
                    } else {
                        cand.quality.refresh_rtt_preserving_loss(latency);
                    }
                    cand.quality_at = Some(now);
                    cand.mtu_recovery_successes = cand.mtu_recovery_successes.saturating_add(1);
                    cand.last_mtu_recovery_pong_at = Some(now);
                    if cand.mtu_recovery_successes >= MTU_RECOVERY_CONFIRM_THRESHOLD {
                        cand.mtu_blackhole = false;
                        cand.mtu_recovery_successes = 0;
                        cand.last_mtu_recovery_pong_at = None;
                        // Keep `mtu_verified = false` on recovery exit so the next `2s` pinger tick
                        // immediately validates `1200 B` delivery under real bulk traffic (`[RT-I1]`).
                        cand.mtu_verified = false;
                        cand.mtu_verified_streak = 0;
                        self.mtu_state_changed = true;
                        crate::metrics::metrics().mtu_blackhole_cleared.inc();
                    } else if self.best != Some(to) {
                        count_direct_rx = false;
                    }
                } else {
                    cand.mtu_verified = true;
                    cand.mtu_verified_streak = cand.mtu_verified_streak.saturating_add(1);
                    if cand.mtu_verified_streak >= 2 {
                        cand.mtu_blackhole_episodes = 0;
                    }
                    if cand.latency.is_none() || quality_stale {
                        cand.latency = Some(latency);
                        if quality_stale {
                            cand.quality = ProbeQuality::default();
                        }
                        cand.quality_at = Some(now);
                        cand.quality.record_pong(latency);
                    }
                }
            } else {
                cand.last_small_pong_sent_at = Some(
                    cand.last_small_pong_sent_at
                        .map_or(sent, |prev| prev.max(sent)),
                );
                cand.latency = Some(latency);
                if cand
                    .quality_at
                    .is_none_or(|at| now.saturating_duration_since(at) > REMEMBERED_QUALITY_MAX_AGE)
                {
                    cand.quality = ProbeQuality::default();
                }
                cand.quality_at = Some(now);
                cand.quality.record_pong(latency);
            }
            if count_direct_rx {
                self.note_direct_rx(now);
            }
            self.recompute_best(now, to);
        }
        Some(latency)
    }

    /// Set or clear the peer's secondary known disco key.
    pub fn set_inactive_disco(&mut self, key: Option<DiscoPublicKey>) {
        self.inactive_disco = key;
    }

    /// Return the peer's secondary known disco key, if any.
    pub fn inactive_disco(&self) -> Option<DiscoPublicKey> {
        self.inactive_disco
    }

    /// Return the disco key that sealed the pong that last confirmed the best address.
    pub fn confirmed_by(&self) -> Option<DiscoPublicKey> {
        self.confirmed_by
    }

    /// Variant of [`note_pong`](Self::note_pong) that records which disco key `sender` answered.
    ///
    /// When the pong arrives from the peer's `inactive_disco` key while an older key still holds a
    /// stale trusted `best`, clear that stale `best`/`trust_until` first so `note_pong` selects
    /// the endpoint the live key actually answered on.
    pub fn note_pong_from(
        &mut self,
        tx_id: TxId,
        from: SocketAddr,
        now: Instant,
        sender: DiscoPublicKey,
    ) -> Option<Duration> {
        let infight = self.in_flight.get(&tx_id).map(|i| (i.to, i.sent))?;
        let (to, sent) = infight;
        // A stale-key pong for a probe sent before the current best was confirmed by the active
        // key must not clear that newer confirmation or become the best path.
        if self.inactive_disco == Some(sender)
            && self
                .best_confirmed_at
                .is_some_and(|confirmed| sent < confirmed)
        {
            return None;
        }
        let will_confirm = self.candidates.contains_key(&to)
            || (from.ip().to_canonical(), from.port()) == (to.ip().to_canonical(), to.port());
        if self.inactive_disco == Some(sender)
            && self.confirmed_by != Some(sender)
            && will_confirm
            && self
                .best_confirmed_at
                .is_none_or(|confirmed| sent >= confirmed)
        {
            self.best = None;
            self.best_source_verified = false;
            self.trust_until = None;
            self.best_confirmed_at = None;
        }
        let rtt = self.note_pong(tx_id, from, now)?;
        if will_confirm && self.best == Some(to) && self.best_addr(now).is_some() {
            self.confirmed_by = Some(sender);
        }
        Some(rtt)
    }

    /// Like [`note_pong_from`](Self::note_pong_from), and also records the socket's observed
    /// `local_ip` onto the pinged candidate when present and family-compatible.
    pub fn note_pong_from_with_local_ip(
        &mut self,
        tx_id: TxId,
        from: SocketAddr,
        local_ip: Option<core::net::IpAddr>,
        now: Instant,
        sender: DiscoPublicKey,
    ) -> Option<Duration> {
        let target = self.in_flight.get(&tx_id).map(|i| i.to);
        let rtt = self.note_pong_from(tx_id, from, now, sender)?;
        if let (Some(to), Some(ip)) = (target, local_ip)
            && (from.ip().to_canonical(), from.port()) == (to.ip().to_canonical(), to.port())
        {
            self.set_candidate_local_ip(to, Some(ip));
        }
        Some(rtt)
    }

    /// Record or clear the sticky `local_ip` associated with candidate `addr`.
    pub fn set_candidate_local_ip(
        &mut self,
        addr: SocketAddr,
        local_ip: Option<core::net::IpAddr>,
    ) {
        let Some(cand) = self.candidates.get_mut(&addr) else {
            return;
        };
        match local_ip.map(|ip| ip.to_canonical()) {
            None => cand.local_ip = None,
            Some(ip) if ip.is_ipv4() == addr.is_ipv4() => cand.local_ip = Some(ip),
            Some(_) => {}
        }
    }

    /// Return the cached sticky `local_ip` for candidate `addr`, if any.
    pub fn candidate_local_ip(&self, addr: SocketAddr) -> Option<core::net::IpAddr> {
        self.candidates.get(&addr).and_then(|c| c.local_ip)
    }

    /// Record whether `UDP_SEGMENT` (UDP GSO) failed on candidate `addr` (e.g. PPPoE `EIO`).
    pub fn set_candidate_gso_disabled(&mut self, addr: SocketAddr, disabled: bool) {
        if let Some(cand) = self.candidates.get_mut(&addr) {
            cand.gso_disabled = disabled;
        }
    }

    /// Whether `UDP_SEGMENT` has been disabled for candidate `addr`.
    pub fn candidate_gso_disabled(&self, addr: SocketAddr) -> bool {
        self.candidates.get(&addr).is_some_and(|c| c.gso_disabled)
    }

    /// The current best confirmed direct address together with its sticky `local_ip`, if any.
    pub fn best_addr_and_local_ip(
        &self,
        now: Instant,
    ) -> Option<(SocketAddr, Option<core::net::IpAddr>)> {
        let best = self.best_addr(now)?;
        Some((best, self.candidate_local_ip(best)))
    }

    /// The current best (confirmed, trusted) direct address for this peer, if any.
    ///
    /// Returns `None` once trust expires, which is the signal for the caller to fall back to
    /// DERP — never to dial the host network directly.
    pub fn best_addr(&self, now: Instant) -> Option<SocketAddr> {
        match self.trust_until {
            Some(until) if now <= until => self.best,
            _ => None,
        }
    }

    /// The current best direct address **and its last-measured round-trip latency**, if a trusted
    /// direct path is confirmed. `None` under the same condition as [`best_addr`](Self::best_addr)
    /// (no path / trust expired). The latency is the RTT from the most recent ping/pong that
    /// confirmed this path — up to one probe interval stale, not a fresh on-demand measurement.
    /// Backs the per-peer direct-path latency a status/ping reporter surfaces (Go
    /// `ipnstate.PeerStatus`-style RTT).
    pub fn best_addr_and_latency(&self, now: Instant) -> Option<(SocketAddr, Duration)> {
        let best = self.best_addr(now)?;
        // The best addr is only ever set by `recompute_best` from a candidate that has a measured
        // latency, so this lookup is `Some` whenever `best_addr` is — but resolve it through the map
        // rather than assume, so a future change to `best` selection can't silently desync.
        let latency = self.candidates.get(&best).and_then(|c| c.latency)?;
        Some((best, latency))
    }

    /// Rolling quality metrics (`ProbeQuality`) for the currently trusted best direct address, if any.
    pub fn best_quality(&self, now: Instant) -> Option<ProbeQuality> {
        let best = self.best_addr(now)?;
        let cand = self.candidates.get(&best)?;
        let fresh = cand
            .quality_at
            .is_some_and(|at| now.saturating_duration_since(at) <= REMEMBERED_QUALITY_MAX_AGE);
        fresh.then_some(cand.quality)
    }

    /// Last-measured direct `ProbeQuality` retained across `TRUST_DURATION` idle windows.
    ///
    /// Never used to route datagrams directly without fresh pong confirmation; used only as a
    /// non-binding historical hint for ranking idle relay servers and skipping the cold-start
    /// direct grace window on peers already known to have degraded direct paths.
    pub fn remembered_direct_quality(&self, now: Instant) -> Option<ProbeQuality> {
        let fresh = |c: &Candidate| {
            c.quality_at
                .is_some_and(|at| now.saturating_duration_since(at) <= REMEMBERED_QUALITY_MAX_AGE)
                && c.quality.ewma_rtt().is_some()
        };
        if let Some(best) = self.best
            && let Some(cand) = self.candidates.get(&best)
            && fresh(cand)
        {
            return Some(cand.quality);
        }
        self.candidates
            .values()
            .filter(|c| fresh(c))
            .min_by_key(|c| {
                c.quality
                    .effective_score_ms(crate::quality::DEFAULT_DIRECT_COST_PERMILLE, 0)
                    .unwrap_or(u64::MAX)
            })
            .map(|c| c.quality)
    }

    /// Record an explicit synthetic loss sample against `addr` (used by deterministic smart-path
    /// failover unit tests).
    #[cfg(test)]
    pub(crate) fn note_candidate_loss(&mut self, addr: SocketAddr) {
        self.candidates
            .entry(addr)
            .or_default()
            .quality
            .record_loss();
    }

    /// Whether the best path warrants a re-ping. Fires once the path is within
    /// `REFRESH_BEFORE_EXPIRY` of its `trust_until` — *proactively, before* trust lapses — so a
    /// fresh pong re-confirms the path inside the current trust window and `best_addr` never goes
    /// dark for an active peer (Go magicsock's heartbeat-before-expiry behavior). Always `true` when
    /// there is no trusted path yet (nothing to lose by probing).
    ///
    /// Under silent disco ([`set_heartbeat_disabled`](Self::set_heartbeat_disabled)) the lead is
    /// dropped and the gate opens only once there is no trusted path at all. The lead exists solely
    /// to get the heartbeat in *ahead of* expiry; with no heartbeat to schedule there is nothing to
    /// be early for, and keeping it would reopen this gate every trust window on a peer control
    /// asked this node to go quiet to. What is left is Go's own trigger for the suppressed case —
    /// `send()` calls `sendDiscoPingsLocked` when `!bestAddr.isValid() || now.After(
    /// trustBestAddrUntil)` — so a silenced peer whose path really has lapsed still rediscovers one.
    pub fn needs_refresh(&self, now: Instant) -> bool {
        if self.heartbeat_disabled {
            return self.best_addr(now).is_none();
        }
        match self.trust_until {
            Some(until) => now + REFRESH_BEFORE_EXPIRY >= until,
            None => true,
        }
    }

    /// Number of in-flight (awaiting-pong) probes. Test-only: pins the `in_flight` prune invariant.
    #[cfg(test)]
    fn in_flight_len(&self) -> usize {
        self.in_flight.len()
    }

    /// The best address as *stored*, ignoring the trust window. `best_addr` cannot tell
    /// "no best" apart from "best kept but untrusted", which is the distinction
    /// [`invalidate_disco_path`](Self::invalidate_disco_path) turns on and which authenticated UDP
    /// receive attribution relies on to recognize a previously verified path.
    pub(crate) fn stored_best(&self) -> Option<SocketAddr> {
        self.best
    }

    /// Whether the stored best is currently backed by a source-verified confirmation under the
    /// peer's active disco key (`false` after a rotation retained it as an address hint).
    pub(crate) fn stored_best_is_verified(&self) -> bool {
        self.best.is_some() && self.best_source_verified
    }

    /// A candidate's measured latency as stored. Test-only: pins that a disco-key change clears
    /// it ([`invalidate_disco_path`](Self::invalidate_disco_path)).
    #[cfg(test)]
    fn stored_latency(&self, addr: SocketAddr) -> Option<Duration> {
        self.candidates.get(&addr).and_then(|c| c.latency)
    }

    /// Compare only the address that just ponged with the current best, as Go's
    /// `handlePongConnLocked` does. Historical RTTs do not prove a path is still alive.
    fn recompute_best(&mut self, now: Instant, confirmed: SocketAddr) {
        let Some(latency) = self.candidates.get(&confirmed).and_then(|c| c.latency) else {
            return;
        };
        let previous = self.best;
        let best_untrusted = self.best_addr(now).is_none();
        let (confirmed_verified, confirmed_blackholed) = self
            .candidates
            .get(&confirmed)
            .map_or((false, false), |c| (c.source_verified, c.mtu_blackhole));
        let better = self
            .best
            .and_then(|addr| {
                self.candidates
                    .get(&addr)
                    .and_then(|c| c.latency.map(|rtt| ((addr, rtt), c.mtu_blackhole)))
            })
            .is_none_or(|(current, current_blackholed)| {
                if !confirmed_blackholed && current_blackholed {
                    true
                } else if confirmed_blackholed && !current_blackholed {
                    false
                } else {
                    better_addr((confirmed, latency), current)
                }
            });
        if best_untrusted || better {
            self.best = Some(confirmed);
            self.best_source_verified = confirmed_verified;
        }
        // A rival's pong cannot refresh the held best. Once that trust expires, the first
        // matching pong wins even if the dead best had a much faster RTT.
        if self.best == Some(confirmed) {
            self.trust_until = Some(now + TRUST_DURATION);
            self.was_trusted_on_last_tick = true;
            self.best_confirmed_at = Some(now);
        }
        // Per-pong detail at trace, like every other per-message line in this crate; the one event
        // an operator wants at debug is the best path changing (Go logs only that: "node %v now
        // using %v" in `handlePongConnLocked`).
        if self.best != previous {
            tracing::debug!(
                ?previous,
                best = ?self.best,
                ?latency,
                best_untrusted,
                "magicsock: best path changed"
            );
        }
        tracing::trace!(%confirmed, ?latency, ?previous, best = ?self.best, best_untrusted,
            "magicsock: pong path selection");
    }
}

#[cfg(test)]
mod tests;
