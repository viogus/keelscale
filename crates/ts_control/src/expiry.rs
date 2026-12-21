//! Node-key expiry enforcement — the port of Go's `expiryManager` (`ipn/ipnlocal/expiry.go`).
//!
//! [`Node::key_expired`](crate::Node::key_expired) only *reports* expiry. This module is what acts
//! on it, and it does the three things upstream's `expiryManager` does:
//!
//! 1. [`ExpiryManager::flag_expired_peer`] — Go `flagExpiredPeers`: mark a peer whose `KeyExpiry`
//!    has passed as [`Node::expired`](crate::Node::expired), clear its endpoints and home DERP, and
//!    break its node key. The peer is deliberately **kept** in the netmap so callers can say *why*
//!    it is unreachable ("peer's node key has expired") instead of "no such peer".
//! 2. [`ExpiryManager::next_peer_expiry`] — Go `nextPeerExpiry`: the soonest *future* expiry across
//!    the peers and the self node, so a caller can arm a timer and re-evaluate when a key actually
//!    expires rather than whenever the next netmap happens to arrive.
//! 3. [`ExpiryManager::on_control_time`] — Go `onControlTime`: remember the delta between the local
//!    clock and `MapResponse.ControlTime`, and make every expiry comparison against the adjusted
//!    time. Without it every comparison silently trusts the local clock.
//!
//! The clock correction is bounded in both directions. A delta smaller than
//! [`MIN_CLOCK_DELTA_SECS`] is stored as zero (control and this node agree closely enough), and a
//! delta-adjusted "now" that
//! lands before [`flag_expired_peers_epoch`] is refused outright — so a control server (or a
//! Headscale) sending a wildly past `ControlTime` cannot expire the whole tailnet.
//!
//! Note that a peer with no expiry at all — `node_key_expiry` is `None`, Go's zero `KeyExpiry`,
//! which is what a tagged node carries — is never expired, however far the clock moves.

use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};
use core::net::SocketAddr;
use std::collections::{HashMap, HashSet};

use chrono::{DateTime, TimeDelta, Utc};
use ts_derp::RegionId;
use ts_keys::NodePublicKey;

use crate::{Node, node::StableId};

/// Read a continuous monotonic boot clock that includes OS suspend/sleep time when supported by
/// the kernel (`CLOCK_BOOTTIME` on Linux, `CLOCK_MONOTONIC` on Darwin/FreeBSD) so expiry tracking
/// advances across sleep without double-counting NTP wall-clock steps (`[M-07]`).
#[must_use]
pub fn monotonic_boottime() -> Option<std::time::Duration> {
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    ))]
    {
        #[cfg(target_os = "linux")]
        let clock_id = libc::CLOCK_BOOTTIME;
        #[cfg(not(target_os = "linux"))]
        let clock_id = libc::CLOCK_MONOTONIC;

        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid writable `timespec` pointer for `clock_gettime`.
        let rc = unsafe { libc::clock_gettime(clock_id, &mut ts) };
        if rc == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
            let secs = u64::try_from(ts.tv_sec).ok()?;
            let nanos = u32::try_from(ts.tv_nsec).ok()?;
            return Some(std::time::Duration::new(secs, nanos));
        }
        None
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )))]
    {
        None
    }
}

fn elapsed_with_boottime(
    mono_now: std::time::Instant,
    sample_mono: std::time::Instant,
    boot_now: Option<std::time::Duration>,
    sample_boot: Option<std::time::Duration>,
) -> std::time::Duration {
    let mono_d = mono_now.saturating_duration_since(sample_mono);
    match (boot_now, sample_boot) {
        (Some(bn), Some(sb)) => mono_d.max(bn.saturating_sub(sb)),
        _ => mono_d,
    }
}

/// The hardcoded epoch a delta-adjusted "now" must not precede — Go `flagExpiredPeersEpoch`
/// (`ipn/ipnlocal/expiry.go`), the approximate time upstream wrote that code (2023-01-10).
///
/// Extra defence in depth: if control sends a `ControlTime` far enough in the past that the
/// adjusted clock lands before this, we refuse to reason about expiry at all rather than expire
/// every peer in the tailnet.
pub const FLAG_EXPIRED_PEERS_EPOCH_UNIX: i64 = 1_673_373_066;

/// [`FLAG_EXPIRED_PEERS_EPOCH_UNIX`] as a timestamp.
///
/// # Panics
/// Never: the constant is a valid Unix second.
#[must_use]
pub fn flag_expired_peers_epoch() -> DateTime<Utc> {
    DateTime::from_timestamp(FLAG_EXPIRED_PEERS_EPOCH_UNIX, 0)
        .expect("FLAG_EXPIRED_PEERS_EPOCH_UNIX is a representable timestamp")
}

/// Below this, the offset between local time and control's `ControlTime` is treated as zero — Go
/// `minClockDelta` (`ipn/ipnlocal/expiry.go`), one minute.
pub const MIN_CLOCK_DELTA_SECS: i64 = 60;

/// How far past a computed next-expiry a caller should aim its timer, so the peer is unambiguously
/// expired by the time the timer runs — Go's `nextExpiry.Sub(now) + 10*time.Second`
/// (`ipn/ipnlocal/local.go`, `setControlClientStatusLocked`).
pub const EXPIRY_TIMER_SLACK_SECS: i64 = 10;

/// The floor a clock-skewed next-expiry is pushed to, so a timer built from it cannot fire
/// immediately — Go's `localNow.Add(30 * time.Second)` in `nextPeerExpiry`.
pub const CLOCK_SKEW_EXPIRY_FLOOR_SECS: i64 = 30;

/// The error a peerAPI dial to an expired peer is refused with — Go
/// `errors.New("peer's node key has expired")` (`ipn/ipnlocal/local.go`).
pub const PEER_KEY_EXPIRED: &str = "peer's node key has expired";

/// The outcome of an expiry pass over one peer — [`ExpiryManager::flag_expired_peer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlaggedPeer {
    /// The rewritten peer, for the caller to re-install in place of the one it passed in.
    pub peer: Node,
    /// Whether this is the *first* pass that found this peer in its new state, and so the one worth
    /// logging.
    ///
    /// Go keeps a `previouslyExpired` set for exactly this: on a full netmap, control restates an
    /// expired peer unflagged every time, so the rewrite has to be redone on every response while
    /// the log line must appear once. `false` means "same episode, already reported".
    pub first_transition: bool,
}

/// What flagging a peer expired destroys, kept so extending the peer's expiry can put it back.
///
/// Upstream needs no such record: `flagExpiredPeers` rewrites a netmap freshly derived from
/// `controlclient`'s pristine peer store, so the next map response carries the real key, the real
/// endpoints and the real home DERP again. Here the peer db is the only copy, so an expiry-only
/// [`PeerChange`](crate::PeerChange) — which is exactly how control extends a key — would otherwise
/// leave a recovered peer with a usable key and no way to route to it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PristinePeer {
    /// The peer's real node key, before [`ts_keys::node_public_with_bad_old_prefix`] broke it.
    node_key: NodePublicKey,
    /// The peer's direct-path candidates (`tailcfg.Node.Endpoints`), before they were cleared.
    underlay_addresses: Vec<SocketAddr>,
    /// The peer's home DERP region, before it was cleared.
    derp_region: Option<RegionId>,
    /// Expiry timestamp that triggered local flagging, preventing backward `ControlTime` skew from
    /// resurrecting a peer whose expiry was never actually extended (`[H-01]`).
    expired_at_expiry: Option<DateTime<Utc>>,
    /// Whether control explicitly asserted `expired == true` for this memoized key (`[H-01]`).
    wire_expired: bool,
    /// Original 32-byte canonical X25519 key when latched as wire-expired so eviction pinning
    /// works even though `node_key` stores the `bad01...` broken form (`[H-02]`).
    wire_key_canon: Option<[u8; 32]>,
}

type ControlTimeSample = (
    DateTime<Utc>,
    DateTime<Utc>,
    std::time::Instant,
    Option<std::time::Duration>,
);
type ControlTimeOrigin = (
    DateTime<Utc>,
    std::time::Instant,
    Option<std::time::Duration>,
);

/// Tracks expired peers and the local-to-control clock delta, and mutates peers to reflect expiry.
///
/// Go `ipnlocal.expiryManager`. One instance per node, owned by whatever holds the peer set (here:
/// `ts_runtime`'s peer tracker), and driven from the netmap stream.
#[derive(Debug, Default, Clone)]
pub struct ExpiryManager {
    /// Peers already flagged expired, so a transition is logged (and acted on) once rather than on
    /// every netmap — Go `previouslyExpired`, which maps a stable id to a `bool`.
    ///
    /// This fork stores the peer state the flagging pass **destroys** ([`PristinePeer`]) instead of
    /// a bare `true`. Upstream can afford a `bool` because `controlclient` keeps an unmutated peer
    /// store and `flagExpiredPeers` only ever mutates a freshly-derived netmap; here the peer db
    /// *is* the store, so the rewrite is in place and unrecoverable without a memo. Remembering it
    /// under the same key, with the same lifetime (dropped the moment the peer is no longer
    /// expired), restores upstream's behaviour when control extends a peer's expiry with a
    /// field-level patch that does not restate those fields.
    previously_expired: BTreeMap<StableId, PristinePeer>,

    /// The offset to add to local time to get control's time — Go `clockDelta`, such that
    /// `now() + clock_delta == MapResponse.ControlTime`. Zero until control sends a `ControlTime`
    /// that differs by more than [`MIN_CLOCK_DELTA_SECS`].
    clock_delta: TimeDelta,

    /// Highest accepted `(control_time, local_now, mono_now, boot_now)` anchor used to reject large
    /// backward jumps (`[H-02]`, `[H-03]`, `[M-07]`) using monotonic/boottime elapsed time so
    /// wall-clock NTP jumps cannot skew or rewind expiry checks while suspend still advances.
    control_time_anchor: Option<ControlTimeSample>,

    /// First accepted pre-NTP `(control_time, mono_now, boot_now)` origin so repeated `+24h`
    /// frames cannot ratchet `control_time_anchor` forward (`[H-01]`).
    pre_ntp_origin: Option<ControlTimeOrigin>,

    /// Most recently accepted `(local_now, mono_now)` pair used to floor `local_now` monotonically
    /// regardless of uptime or whether `control_time_anchor` advanced (`[M-01]`).
    local_mono_anchor: Option<(DateTime<Utc>, std::time::Instant)>,

    /// Optional minimum `control_time` watermark (e.g., persisted from prior runs) below which
    /// `ControlTime` updates are rejected and `control_now` cannot fall (`[M-02]`, `[H-01]`, `[H-03]`).
    min_control_time_floor: Option<ControlTimeOrigin>,

    /// Static raw lower bound of persisted/configured `ControlTime` watermarks (never decremented
    /// by `MAX_BACKWARD_SKEW_SECS`, `[H-03]`).
    min_control_time_raw_floor: Option<DateTime<Utc>>,

    /// Full 32-byte canonical X25519 keys latched as wire-expired (`[H-02]`), avoiding the
    /// 48-bit truncation collision of `canonical_broken` and exceeding `MAX_NETMAP_PEERS`.
    wire_expired_keys: HashSet<[u8; 32]>,
    wire_expired_order: VecDeque<[u8; 32]>,

    /// Broken (`bad01...`) representations matched strictly on non-wire (`!is_wire_node`)
    /// re-evaluations of already-sanitized peers (`[H-02]`).
    wire_expired_broken: HashSet<NodePublicKey>,
    wire_expired_broken_order: VecDeque<NodePublicKey>,

    /// Full 32-byte canonical X25519 keys latched as locally expired with their highest
    /// `expired_at_expiry` floor and monotonic generation tag, surviving `StableId` rotation,
    /// key-bounce, and `retain_peers` (`[H-02]`).
    local_expired_keys: HashMap<[u8; 32], (Option<DateTime<Utc>>, u64)>,
    local_expired_order: VecDeque<([u8; 32], u64)>,
    next_latch_gen: u64,

    /// Highest accepted `ControlTime` observed by `on_control_time_at`, kept separate from
    /// `min_control_time_floor` so forward skew corrections still work (`[H-01]`).
    max_accepted_ct: Option<DateTime<Utc>>,

    /// Most recently accepted `(control_time, sample_local, sample_mono, sample_boot)` sample so
    /// forward NTP wall-clock jumps never double-count positive `clock_delta` while suspend still
    /// advances via boottime (`[H-03]`, `[M-07]`).
    last_accepted_sample: Option<ControlTimeSample>,
}

const MAX_LATCHED_EXPIRED_KEYS: usize = 36_864;

fn canonical_bytes(key: NodePublicKey) -> [u8; 32] {
    ts_keys::canonicalize_x25519_public(key.to_bytes())
}

fn canonical_broken(key: NodePublicKey) -> NodePublicKey {
    ts_keys::node_public_with_bad_old_prefix(NodePublicKey::from(canonical_bytes(key)))
}

impl ExpiryManager {
    /// A manager with no known expired peers and no clock correction.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn latch_wire_expired_key(&mut self, key: NodePublicKey) {
        let canon = canonical_bytes(key);
        if self.wire_expired_keys.insert(canon) {
            self.wire_expired_order.push_back(canon);
            if self.wire_expired_order.len() > MAX_LATCHED_EXPIRED_KEYS {
                let pinned: HashSet<[u8; 32]> = self
                    .previously_expired
                    .values()
                    .map(|m| {
                        m.wire_key_canon
                            .unwrap_or_else(|| canonical_bytes(m.node_key))
                    })
                    .collect();
                let mut attempts = 0usize;
                let max_attempts = self.wire_expired_order.len();
                while self.wire_expired_order.len() > MAX_LATCHED_EXPIRED_KEYS
                    && attempts < max_attempts
                {
                    if let Some(cand) = self.wire_expired_order.pop_front() {
                        if pinned.contains(&cand) {
                            self.wire_expired_order.push_back(cand);
                            attempts += 1;
                        } else {
                            self.wire_expired_keys.remove(&cand);
                            break;
                        }
                    }
                }
                while self.wire_expired_order.len() > MAX_LATCHED_EXPIRED_KEYS {
                    if let Some(evicted) = self.wire_expired_order.pop_front() {
                        self.wire_expired_keys.remove(&evicted);
                    }
                }
            }
        }
        let broken = canonical_broken(key);
        if self.wire_expired_broken.insert(broken) {
            self.wire_expired_broken_order.push_back(broken);
            if self.wire_expired_broken_order.len() > MAX_LATCHED_EXPIRED_KEYS {
                let pinned_broken: HashSet<NodePublicKey> = self
                    .previously_expired
                    .values()
                    .filter(|m| m.wire_expired)
                    .map(|m| m.node_key)
                    .collect();
                let mut attempts = 0usize;
                let max_attempts = self.wire_expired_broken_order.len();
                while self.wire_expired_broken_order.len() > MAX_LATCHED_EXPIRED_KEYS
                    && attempts < max_attempts
                {
                    if let Some(cand) = self.wire_expired_broken_order.pop_front() {
                        if pinned_broken.contains(&cand) {
                            self.wire_expired_broken_order.push_back(cand);
                            attempts += 1;
                        } else {
                            self.wire_expired_broken.remove(&cand);
                            break;
                        }
                    }
                }
                while self.wire_expired_broken_order.len() > MAX_LATCHED_EXPIRED_KEYS {
                    if let Some(evicted) = self.wire_expired_broken_order.pop_front() {
                        self.wire_expired_broken.remove(&evicted);
                    }
                }
            }
        }
    }

    fn latch_local_expired_key(&mut self, canon: [u8; 32], expiry: Option<DateTime<Utc>>) {
        self.next_latch_gen = self.next_latch_gen.wrapping_add(1);
        let latch_gen = self.next_latch_gen;
        if let Some(occ) = self.local_expired_keys.get_mut(&canon) {
            let merged = match (occ.0, expiry) {
                (Some(old_exp), Some(new_exp)) => Some(old_exp.max(new_exp)),
                (old_exp, new_exp) => old_exp.or(new_exp),
            };
            *occ = (merged, latch_gen);
            self.local_expired_order.push_back((canon, latch_gen));
        } else {
            if self.local_expired_keys.len() >= MAX_LATCHED_EXPIRED_KEYS {
                let pinned: HashSet<[u8; 32]> = self
                    .previously_expired
                    .values()
                    .map(|m| canonical_bytes(m.node_key))
                    .collect();
                let mut attempts = 0usize;
                let max_attempts = self.local_expired_order.len();
                let mut evicted_one = false;
                while attempts < max_attempts {
                    let Some((cand, cand_gen)) = self.local_expired_order.pop_front() else {
                        break;
                    };
                    if self
                        .local_expired_keys
                        .get(&cand)
                        .is_none_or(|&(_, cur_gen)| cur_gen != cand_gen)
                    {
                        attempts += 1;
                        continue;
                    }
                    if pinned.contains(&cand) {
                        self.local_expired_order.push_back((cand, cand_gen));
                        attempts += 1;
                    } else {
                        self.local_expired_keys.remove(&cand);
                        evicted_one = true;
                        break;
                    }
                }
                if !evicted_one {
                    while let Some((cand, cand_gen)) = self.local_expired_order.pop_front() {
                        if self
                            .local_expired_keys
                            .get(&cand)
                            .is_some_and(|&(_, cur_gen)| cur_gen == cand_gen)
                        {
                            self.local_expired_keys.remove(&cand);
                            break;
                        }
                    }
                }
            }
            self.local_expired_keys.insert(canon, (expiry, latch_gen));
            self.local_expired_order.push_back((canon, latch_gen));
        }
        if self.local_expired_order.len() > MAX_LATCHED_EXPIRED_KEYS * 4 {
            let live = &self.local_expired_keys;
            self.local_expired_order
                .retain(|(cand, cand_gen)| live.get(cand).is_some_and(|&(_, g)| g == *cand_gen));
        }
    }

    fn floored_watermark_at(
        &self,
        mono_now: std::time::Instant,
        boot_now: Option<std::time::Duration>,
    ) -> Option<DateTime<Utc>> {
        let (floor, floor_mono, floor_boot) = self.min_control_time_floor?;
        let elapsed_secs =
            elapsed_with_boottime(mono_now, floor_mono, boot_now, floor_boot).as_secs();
        Some(
            floor
                .checked_add_signed(TimeDelta::seconds(
                    i64::try_from(elapsed_secs).unwrap_or(i64::MAX),
                ))
                .unwrap_or(DateTime::<Utc>::MAX_UTC),
        )
    }

    #[cfg(test)]
    fn effective_min_floor_at(
        &self,
        mono_now: std::time::Instant,
        anchored: bool,
    ) -> Option<DateTime<Utc>> {
        self.effective_min_floor_with_boottime(mono_now, None, anchored)
    }

    fn effective_min_floor_with_boottime(
        &self,
        mono_now: std::time::Instant,
        boot_now: Option<std::time::Duration>,
        anchored: bool,
    ) -> Option<DateTime<Utc>> {
        let wm = self.floored_watermark_at(mono_now, boot_now);
        if !anchored {
            return match (wm, self.min_control_time_raw_floor) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
        }
        let skewed_wm = wm.map(|w| {
            w.checked_sub_signed(TimeDelta::seconds(600))
                .unwrap_or_else(flag_expired_peers_epoch)
        });
        match (skewed_wm, self.min_control_time_raw_floor) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }
    }

    /// Install a monotonic lower-bound watermark below which `ControlTime` cannot rewind
    /// (`[M-02]`, `[H-01]`, `[H-02]`, `[H-03]`).
    pub fn set_min_control_time_floor(&mut self, floor: DateTime<Utc>) {
        self.set_min_control_time_floor_with_boottime(
            floor,
            std::time::Instant::now(),
            monotonic_boottime(),
        );
    }

    /// Time-injectable variant of [`set_min_control_time_floor`](Self::set_min_control_time_floor).
    pub fn set_min_control_time_floor_at(
        &mut self,
        floor: DateTime<Utc>,
        mono_now: std::time::Instant,
    ) {
        self.set_min_control_time_floor_with_boottime(floor, mono_now, None);
    }

    /// Boottime-injectable variant of [`set_min_control_time_floor`](Self::set_min_control_time_floor).
    pub fn set_min_control_time_floor_with_boottime(
        &mut self,
        floor: DateTime<Utc>,
        mono_now: std::time::Instant,
        boot_now: Option<std::time::Duration>,
    ) {
        let year = chrono::Datelike::year(&floor);
        if !(1970..=9999).contains(&year) || floor < flag_expired_peers_epoch() {
            return;
        }
        self.min_control_time_raw_floor = Some(
            self.min_control_time_raw_floor
                .map_or(floor, |prev| prev.max(floor)),
        );
        if self
            .floored_watermark_at(mono_now, boot_now)
            .is_none_or(|cur| floor > cur)
        {
            self.min_control_time_floor = Some((floor, mono_now, boot_now));
        }
    }

    /// Highest accepted `ControlTime` watermark observed by this manager (`[H-01]`, `[H-02]`, `[H-03]`).
    #[must_use]
    pub fn max_accepted_control_time(&self) -> Option<DateTime<Utc>> {
        match (
            self.max_accepted_ct,
            self.effective_min_floor_with_boottime(
                std::time::Instant::now(),
                monotonic_boottime(),
                false,
            ),
        ) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }
    }

    fn effective_local_now_at(
        &self,
        local_now: DateTime<Utc>,
        mono_now: std::time::Instant,
    ) -> DateTime<Utc> {
        let Some((anchor_local, anchor_mono)) = self.local_mono_anchor else {
            return local_now;
        };
        let elapsed_secs = mono_now.saturating_duration_since(anchor_mono).as_secs();
        let mono_local = anchor_local
            .checked_add_signed(TimeDelta::seconds(
                i64::try_from(elapsed_secs).unwrap_or(i64::MAX),
            ))
            .unwrap_or(DateTime::<Utc>::MAX_UTC);
        local_now.max(mono_local)
    }

    /// Record a `MapResponse.ControlTime` — Go `onControlTime`.
    ///
    /// Stores the delta between control's clock and monotonic-floored local time when it exceeds
    /// [`MIN_CLOCK_DELTA_SECS`] in either direction, and **clears** it back to zero when it does
    /// not (control and this node agree; a previously-recorded skew has been corrected). Returns
    /// the delta now in effect.
    pub fn on_control_time(
        &mut self,
        control_time: DateTime<Utc>,
        local_now: DateTime<Utc>,
    ) -> TimeDelta {
        self.on_control_time_with_boottime(
            control_time,
            local_now,
            std::time::Instant::now(),
            monotonic_boottime(),
        )
    }

    /// Time-injectable variant of [`on_control_time`](Self::on_control_time) (`[H-02]`).
    pub fn on_control_time_at(
        &mut self,
        control_time: DateTime<Utc>,
        local_now: DateTime<Utc>,
        mono_now: std::time::Instant,
    ) -> TimeDelta {
        self.on_control_time_with_boottime(control_time, local_now, mono_now, None)
    }

    /// Boottime-injectable variant of [`on_control_time`](Self::on_control_time) (`[H-01]`, `[M-07]`).
    pub fn on_control_time_with_boottime(
        &mut self,
        control_time: DateTime<Utc>,
        local_now: DateTime<Utc>,
        mono_now: std::time::Instant,
        boot_now: Option<std::time::Duration>,
    ) -> TimeDelta {
        let year = chrono::Datelike::year(&control_time);
        if !(1970..=9999).contains(&year) || control_time < flag_expired_peers_epoch() {
            tracing::warn!(
                %control_time,
                "ignoring out-of-bounds or pre-epoch MapResponse.ControlTime"
            );
            return self.clock_delta;
        }
        if let Some(floor) = self.effective_min_floor_with_boottime(mono_now, boot_now, true)
            && control_time < floor
        {
            tracing::warn!(
                %control_time,
                %floor,
                "ignoring MapResponse.ControlTime below monotonic watermark floor"
            );
            return self.clock_delta;
        }
        let eff_local = self.effective_local_now_at(local_now, mono_now);
        let epoch_plus_year = flag_expired_peers_epoch() + TimeDelta::days(365);
        let local_trusted = eff_local >= epoch_plus_year
            && self
                .min_control_time_raw_floor
                .is_none_or(|f| eff_local + TimeDelta::days(1) >= f);
        if local_trusted {
            if control_time > eff_local + TimeDelta::days(30) {
                tracing::warn!(
                    %control_time,
                    %eff_local,
                    "ignoring far-future MapResponse.ControlTime"
                );
                return self.clock_delta;
            }
        } else {
            if year > 2100 {
                tracing::warn!(
                    %control_time,
                    "ignoring far-future pre-NTP MapResponse.ControlTime"
                );
                return self.clock_delta;
            }
            if let Some((orig_ct, orig_mono, orig_boot)) = self.pre_ntp_origin {
                let orig_elapsed = TimeDelta::from_std(elapsed_with_boottime(
                    mono_now, orig_mono, boot_now, orig_boot,
                ))
                .unwrap_or(TimeDelta::zero());
                let orig_expected = orig_ct
                    .checked_add_signed(orig_elapsed)
                    .unwrap_or(DateTime::<Utc>::MAX_UTC);
                if control_time > orig_expected + TimeDelta::hours(24) {
                    tracing::warn!(
                        %control_time,
                        %orig_expected,
                        "ignoring pre-NTP forward jump in MapResponse.ControlTime"
                    );
                    return self.clock_delta;
                }
            }
        }
        if self.control_time_anchor.is_none()
            && local_trusted
            && control_time < eff_local - TimeDelta::days(30)
        {
            tracing::warn!(
                %control_time,
                %eff_local,
                "ignoring extreme backward initial MapResponse.ControlTime"
            );
            return self.clock_delta;
        }
        const MAX_BACKWARD_SKEW_SECS: i64 = 600;
        let max_backward = TimeDelta::seconds(MAX_BACKWARD_SKEW_SECS);
        let is_correction_to_local = local_trusted
            && (control_time - eff_local).abs() <= TimeDelta::seconds(MIN_CLOCK_DELTA_SECS);
        let mut advance_anchor = self.control_time_anchor.is_none();
        let mut was_downward_local_correction = false;
        if let Some((prev_ct, prev_local, prev_mono, prev_boot)) = self.control_time_anchor {
            let elapsed = TimeDelta::from_std(elapsed_with_boottime(
                mono_now, prev_mono, boot_now, prev_boot,
            ))
            .unwrap_or(TimeDelta::zero());
            let expected_now = prev_ct
                .checked_add_signed(elapsed)
                .unwrap_or(DateTime::<Utc>::MAX_UTC);
            let expected_min = expected_now
                .checked_sub_signed(max_backward)
                .unwrap_or(flag_expired_peers_epoch());
            if !is_correction_to_local && control_time < expected_min {
                tracing::warn!(
                    %control_time,
                    %expected_min,
                    "ignoring backward-regressed MapResponse.ControlTime"
                );
                return self.clock_delta;
            }
            if is_correction_to_local && control_time < expected_min {
                let expected_local_min = prev_local
                    .checked_add_signed(elapsed)
                    .unwrap_or(DateTime::<Utc>::MAX_UTC)
                    .checked_sub_signed(max_backward)
                    .unwrap_or(flag_expired_peers_epoch());
                if prev_local < epoch_plus_year
                    || self.clock_delta <= TimeDelta::seconds(MIN_CLOCK_DELTA_SECS)
                    || eff_local < expected_local_min
                {
                    tracing::warn!(
                        %control_time,
                        %expected_min,
                        "ignoring backward local-correction MapResponse.ControlTime"
                    );
                    return self.clock_delta;
                }
                advance_anchor = true;
                was_downward_local_correction = true;
            } else if control_time > expected_now {
                advance_anchor = true;
            }
        }
        if local_trusted {
            self.pre_ntp_origin = None;
        } else if self.pre_ntp_origin.is_none() {
            self.pre_ntp_origin = Some((control_time, mono_now, boot_now));
        }
        if advance_anchor {
            self.control_time_anchor = Some((control_time, eff_local, mono_now, boot_now));
        }
        if was_downward_local_correction {
            let floored = match self.effective_min_floor_with_boottime(mono_now, boot_now, false) {
                Some(f) => control_time.max(f),
                None => control_time,
            };
            self.max_accepted_ct = Some(floored);
        } else {
            self.max_accepted_ct = Some(
                self.max_accepted_ct
                    .map_or(control_time, |prev| prev.max(control_time)),
            );
        }
        if eff_local >= flag_expired_peers_epoch() {
            let prev_mono_local = self.local_mono_anchor.map(|(al, am)| {
                let elapsed_secs = mono_now.saturating_duration_since(am).as_secs();
                al.checked_add_signed(TimeDelta::seconds(
                    i64::try_from(elapsed_secs).unwrap_or(i64::MAX),
                ))
                .unwrap_or(DateTime::<Utc>::MAX_UTC)
            });
            let anchor_local =
                if eff_local > control_time + TimeDelta::seconds(MIN_CLOCK_DELTA_SECS) {
                    control_time.max(prev_mono_local.unwrap_or(control_time))
                } else {
                    eff_local
                };
            if anchor_local >= flag_expired_peers_epoch() {
                self.local_mono_anchor = Some((anchor_local, mono_now));
            }
        }
        self.last_accepted_sample = Some((control_time, eff_local, mono_now, boot_now));
        let delta = control_time - eff_local;
        self.clock_delta = if delta.abs() > TimeDelta::seconds(MIN_CLOCK_DELTA_SECS) {
            delta
        } else {
            TimeDelta::zero()
        };
        self.clock_delta
    }

    /// Prune memoized `previously_expired` entries for peers that are
    /// no longer present in the live peer database (`[M-08]`).
    pub fn retain_peers(&mut self, mut keep: impl FnMut(&StableId) -> bool) {
        self.previously_expired.retain(|id, _| keep(id));
    }

    /// The stored local-to-control clock offset (Go `clockDelta`). Zero when control's clock is
    /// within [`MIN_CLOCK_DELTA_SECS`] of this node's, or before any `ControlTime` has arrived.
    #[must_use]
    pub fn clock_delta(&self) -> TimeDelta {
        self.clock_delta
    }

    /// Control's estimated current time — Go `LocalBackend.ControlNow`: `local_now` shifted by the
    /// stored [`clock_delta`](Self::clock_delta), floored against the monotonic `Instant` anchor
    /// when `local_now` jumps backward (`[M-01]`), saturating safely instead of panicking on
    /// arithmetic overflow. Every expiry comparison is made against this, not against the raw local
    /// clock.
    fn shifted_control_now_with_boottime(
        &self,
        local_now: DateTime<Utc>,
        mono_now: std::time::Instant,
        boot_now: Option<std::time::Duration>,
    ) -> Option<DateTime<Utc>> {
        let eff_local = self.effective_local_now_at(local_now, mono_now);
        let wall_shifted = if self.clock_delta > TimeDelta::zero() {
            Some(eff_local)
        } else {
            eff_local.checked_add_signed(self.clock_delta)
        };
        if let Some((_, sample_local, sample_mono, sample_boot)) = self.last_accepted_sample {
            let elapsed_secs =
                elapsed_with_boottime(mono_now, sample_mono, boot_now, sample_boot).as_secs();
            let mono_local = sample_local
                .checked_add_signed(TimeDelta::seconds(
                    i64::try_from(elapsed_secs).unwrap_or(i64::MAX),
                ))
                .unwrap_or(DateTime::<Utc>::MAX_UTC);
            let mono_shifted = mono_local.checked_add_signed(self.clock_delta);
            return match (mono_shifted, wall_shifted) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
        }
        wall_shifted
    }

    #[cfg(test)]
    fn control_now_at(
        &self,
        local_now: DateTime<Utc>,
        mono_now: std::time::Instant,
    ) -> DateTime<Utc> {
        self.control_now_with_boottime(local_now, mono_now, None)
    }

    /// Boottime-injectable variant of [`control_now`](Self::control_now) (`[M-07]`).
    pub fn control_now_with_boottime(
        &self,
        local_now: DateTime<Utc>,
        mono_now: std::time::Instant,
        boot_now: Option<std::time::Duration>,
    ) -> DateTime<Utc> {
        let shifted = self
            .shifted_control_now_with_boottime(local_now, mono_now, boot_now)
            .unwrap_or_else(|| {
                if self.clock_delta >= TimeDelta::zero() {
                    DateTime::<Utc>::MAX_UTC
                } else {
                    DateTime::<Utc>::MIN_UTC
                }
            });
        let mut out = if self.local_mono_anchor.is_none()
            && let Some((prev_ct, _, prev_mono, prev_boot)) = self.control_time_anchor
        {
            let elapsed = TimeDelta::from_std(elapsed_with_boottime(
                mono_now, prev_mono, boot_now, prev_boot,
            ))
            .unwrap_or(TimeDelta::zero());
            let ct_floor = prev_ct
                .checked_add_signed(elapsed)
                .unwrap_or(DateTime::<Utc>::MAX_UTC)
                .checked_sub_signed(TimeDelta::seconds(600))
                .unwrap_or(flag_expired_peers_epoch());
            shifted.max(ct_floor)
        } else {
            shifted
        };
        if let Some(floor) = self.effective_min_floor_with_boottime(
            mono_now,
            boot_now,
            self.control_time_anchor.is_some(),
        ) {
            out = out.max(floor);
        }
        out
    }

    #[must_use]
    pub fn control_now(&self, local_now: DateTime<Utc>) -> DateTime<Utc> {
        self.control_now_with_boottime(local_now, std::time::Instant::now(), monotonic_boottime())
    }

    /// Control's estimated current time, or `None` when it overflows or lands before
    /// [`flag_expired_peers_epoch`] — the guard both `flagExpiredPeers` and `nextPeerExpiry` apply
    /// before doing anything at all.
    fn usable_control_now(&self, local_now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        self.usable_control_now_with_boottime(
            local_now,
            std::time::Instant::now(),
            monotonic_boottime(),
        )
    }

    #[cfg(test)]
    fn usable_control_now_at(
        &self,
        local_now: DateTime<Utc>,
        mono_now: std::time::Instant,
    ) -> Option<DateTime<Utc>> {
        self.usable_control_now_with_boottime(local_now, mono_now, None)
    }

    fn usable_control_now_with_boottime(
        &self,
        local_now: DateTime<Utc>,
        mono_now: std::time::Instant,
        boot_now: Option<std::time::Duration>,
    ) -> Option<DateTime<Utc>> {
        let shifted = match self.shifted_control_now_with_boottime(local_now, mono_now, boot_now) {
            Some(dt) => dt,
            None => {
                return self.effective_min_floor_with_boottime(
                    mono_now,
                    boot_now,
                    self.control_time_anchor.is_some(),
                );
            }
        };
        let mut control_now = if self.local_mono_anchor.is_none()
            && let Some((prev_ct, _, prev_mono, prev_boot)) = self.control_time_anchor
        {
            let elapsed = TimeDelta::from_std(elapsed_with_boottime(
                mono_now, prev_mono, boot_now, prev_boot,
            ))
            .unwrap_or(TimeDelta::zero());
            let ct_floor = prev_ct
                .checked_add_signed(elapsed)
                .unwrap_or(DateTime::<Utc>::MAX_UTC)
                .checked_sub_signed(TimeDelta::seconds(600))
                .unwrap_or(flag_expired_peers_epoch());
            shifted.max(ct_floor)
        } else {
            shifted
        };
        if let Some(floor) = self.effective_min_floor_with_boottime(
            mono_now,
            boot_now,
            self.control_time_anchor.is_some(),
        ) {
            control_now = control_now.max(floor);
        }
        (control_now >= flag_expired_peers_epoch()).then_some(control_now)
    }

    /// Apply the expiry pass to one peer — the body of Go's `flagExpiredPeers` loop.
    ///
    /// Returns the rewritten peer when it had to be changed, and `None` when nothing changed — so a
    /// caller walking a large peer set clones only the handful of peers it has to re-install and
    /// re-publish. [`FlaggedPeer::first_transition`] separates "this peer just expired" from "this
    /// peer was already expired and control restated it unflagged", which is the difference between
    /// a log line and a silent rewrite.
    ///
    /// On expiry the peer is **flagged, never dropped**: `expired` is set, its underlay endpoints
    /// and home DERP are cleared (control does the same for expired nodes), and its node key is
    /// broken with [`ts_keys::node_public_with_bad_old_prefix`] so nothing can handshake with it.
    /// Keeping the row is the point — a caller that tries to reach the peer can then answer
    /// [`PEER_KEY_EXPIRED`] instead of "no such peer".
    ///
    /// Skipped, returning `None`:
    /// - a peer with no expiry at all (`node_key_expiry` is `None` — a tagged node; Go's zero
    ///   `KeyExpiry`), and a peer whose expiry is still in the future. Either way the peer is *not*
    ///   expired, so the pristine key, endpoints and home DERP a previous pass memoized are put
    ///   back (see the manager's own docs) and the memo dropped, exactly where Go does its
    ///   `delete(em.previouslyExpired, ...)`.
    /// - a peer already marked [`Node::expired`](crate::Node::expired) — by control, or by an
    ///   earlier pass. Re-flagging would repeat the log and the invalidation on every netmap.
    /// - every peer, when the delta-adjusted clock is before [`flag_expired_peers_epoch`].
    pub fn flag_expired_peer(
        &mut self,
        peer: &Node,
        local_now: DateTime<Utc>,
    ) -> Option<FlaggedPeer> {
        self.flag_expired_peer_inner(peer, local_now, true)
    }

    /// Re-evaluate an already-stored peer entry mutated by a local `PeersChangedPatch` or timer
    /// tick (`is_wire_node = false`), avoiding latching `wire_expired = true` on routine patches
    /// touching a locally-expired peer (`[H-02]`).
    pub fn flag_expired_peer_from_patch(
        &mut self,
        peer: &Node,
        local_now: DateTime<Utc>,
    ) -> Option<FlaggedPeer> {
        self.flag_expired_peer_inner(peer, local_now, false)
    }

    fn flag_expired_peer_inner(
        &mut self,
        peer: &Node,
        local_now: DateTime<Utc>,
        is_wire_node: bool,
    ) -> Option<FlaggedPeer> {
        let peer_bytes = peer.node_key.to_bytes();
        let is_already_broken = peer_bytes.starts_with(&ts_keys::BAD_OLD_PREFIX);
        let peer_key_is_canonical = ts_keys::is_canonical_x25519_public(&peer_bytes);
        let peer_canon = canonical_bytes(peer.node_key);
        let peer_canon_contributory =
            !is_already_broken && ts_keys::is_contributory_x25519_public(&peer_canon);
        let broken_peer = canonical_broken(peer.node_key);
        if is_wire_node && peer.expired && peer_canon_contributory {
            self.latch_wire_expired_key(NodePublicKey::from(peer_canon));
        }
        let key_wire_latched = if is_wire_node {
            peer_canon_contributory && self.wire_expired_keys.contains(&peer_canon)
        } else {
            (is_already_broken && self.wire_expired_broken.contains(&peer.node_key))
                || (peer_canon_contributory && self.wire_expired_keys.contains(&peer_canon))
        };
        let usable_now = self.usable_control_now(local_now);
        let Some(control_now) = usable_now else {
            if key_wire_latched {
                let is_sanitized_input = peer.expired
                    && peer.underlay_addresses.is_empty()
                    && peer.derp_region.is_none()
                    && peer.node_key == broken_peer;
                self.previously_expired
                    .entry(peer.stable_id.clone())
                    .and_modify(|memo| {
                        memo.wire_expired = true;
                        memo.underlay_addresses.clear();
                        memo.derp_region = None;
                        memo.node_key = broken_peer;
                        if is_wire_node && peer_canon_contributory {
                            memo.wire_key_canon = Some(peer_canon);
                        }
                    })
                    .or_insert_with(|| PristinePeer {
                        node_key: broken_peer,
                        underlay_addresses: Vec::new(),
                        derp_region: None,
                        expired_at_expiry: peer.node_key_expiry,
                        wire_expired: true,
                        wire_key_canon: (is_wire_node && peer_canon_contributory)
                            .then_some(peer_canon),
                    });
                if is_sanitized_input {
                    return None;
                }
                let mut sanitized = peer.clone();
                sanitized.expired = true;
                sanitized.underlay_addresses.clear();
                sanitized.derp_region = None;
                sanitized.node_key = broken_peer;
                return Some(FlaggedPeer {
                    peer: sanitized,
                    first_transition: false,
                });
            }
            if !peer.expired {
                if let Some(pristine) = self.previously_expired.get(&peer.stable_id) {
                    let broken_pristine = canonical_broken(pristine.node_key);
                    let same_key = if is_wire_node {
                        peer_canon == canonical_bytes(pristine.node_key)
                    } else {
                        peer.node_key == broken_pristine
                            || peer_canon == canonical_bytes(pristine.node_key)
                    };
                    if !same_key && peer_canon_contributory {
                        self.previously_expired.remove(&peer.stable_id);
                        return None;
                    }
                    let mut sanitized = peer.clone();
                    sanitized.expired = true;
                    sanitized.underlay_addresses.clear();
                    sanitized.derp_region = None;
                    sanitized.node_key = broken_pristine;
                    return Some(FlaggedPeer {
                        peer: sanitized,
                        first_transition: false,
                    });
                }
                if peer_canon_contributory && self.local_expired_keys.contains_key(&peer_canon) {
                    let mut sanitized = peer.clone();
                    sanitized.expired = true;
                    sanitized.underlay_addresses.clear();
                    sanitized.derp_region = None;
                    sanitized.node_key = broken_peer;
                    return Some(FlaggedPeer {
                        peer: sanitized,
                        first_transition: false,
                    });
                }
                return None;
            }
            let is_sanitized_input = peer.underlay_addresses.is_empty()
                && peer.derp_region.is_none()
                && peer.node_key == broken_peer;
            self.previously_expired
                .entry(peer.stable_id.clone())
                .and_modify(|memo| {
                    let memo_canon = canonical_bytes(memo.node_key);
                    let same_key = if is_wire_node {
                        peer_canon == memo_canon
                    } else {
                        peer.node_key == canonical_broken(memo.node_key) || peer_canon == memo_canon
                    };
                    if !same_key && peer_canon_contributory {
                        memo.node_key = peer.node_key;
                        memo.underlay_addresses.clear();
                        memo.derp_region = None;
                        memo.wire_expired = is_wire_node;
                        memo.wire_key_canon = is_wire_node.then_some(peer_canon);
                    } else if is_wire_node {
                        memo.wire_expired = true;
                        if peer_canon_contributory {
                            memo.wire_key_canon = Some(peer_canon);
                        }
                    }
                })
                .or_insert_with(|| PristinePeer {
                    node_key: peer.node_key,
                    underlay_addresses: Vec::new(),
                    derp_region: None,
                    expired_at_expiry: peer.node_key_expiry,
                    wire_expired: is_wire_node,
                    wire_key_canon: (is_wire_node && peer_canon_contributory).then_some(peer_canon),
                });
            if is_sanitized_input {
                return None;
            }
            let mut sanitized = peer.clone();
            sanitized.underlay_addresses.clear();
            sanitized.derp_region = None;
            sanitized.node_key = broken_peer;
            return Some(FlaggedPeer {
                peer: sanitized,
                first_transition: false,
            });
        };

        // Never treat a canonical key latched as wire-expired as live or extendable even if
        // `StableId` rotated or `node_key_expiry` is `None`/future (`[H-02]`).
        if key_wire_latched {
            let is_sanitized_input = peer.expired
                && peer.underlay_addresses.is_empty()
                && peer.derp_region.is_none()
                && peer.node_key == broken_peer;
            self.previously_expired
                .entry(peer.stable_id.clone())
                .and_modify(|memo| {
                    memo.wire_expired = true;
                    memo.underlay_addresses.clear();
                    memo.derp_region = None;
                    memo.node_key = broken_peer;
                    if is_wire_node && peer_canon_contributory {
                        memo.wire_key_canon = Some(peer_canon);
                    }
                    memo.expired_at_expiry = match (memo.expired_at_expiry, peer.node_key_expiry) {
                        (Some(old_exp), Some(new_exp)) => Some(old_exp.max(new_exp)),
                        (old_exp, new_exp) => old_exp.or(new_exp).or(Some(control_now)),
                    };
                })
                .or_insert_with(|| PristinePeer {
                    node_key: broken_peer,
                    underlay_addresses: Vec::new(),
                    derp_region: None,
                    expired_at_expiry: peer.node_key_expiry.or(Some(control_now)),
                    wire_expired: true,
                    wire_key_canon: (is_wire_node && peer_canon_contributory).then_some(peer_canon),
                });
            if is_sanitized_input {
                return None;
            }
            let mut sanitized = peer.clone();
            sanitized.expired = true;
            sanitized.underlay_addresses.clear();
            sanitized.derp_region = None;
            sanitized.node_key = broken_peer;
            return Some(FlaggedPeer {
                peer: sanitized,
                first_transition: false,
            });
        }

        // Not expired according to `node_key_expiry`. Only restore a locally-flagged peer when
        // `node_key_expiry` strictly advanced beyond the expiry that flagged it (so backward
        // `ControlTime` skew or `None` cannot resurrect expired peers). If `peer.expired` is set
        // by control without a valid extension (e.g., `KeyExpiry: null` or future `KeyExpiry`),
        // fall through to the sanitization block below (`[H-01]`).
        if peer
            .node_key_expiry
            .is_none_or(|expiry| expiry > control_now)
        {
            if let Some(pristine) = self.previously_expired.get(&peer.stable_id) {
                let broken_pristine = canonical_broken(pristine.node_key);
                let pristine_canon = canonical_bytes(pristine.node_key);
                let same_key = if is_wire_node {
                    peer_canon == pristine_canon
                } else {
                    peer.node_key == broken_pristine || peer_canon == pristine_canon
                };
                if !same_key && peer_canon_contributory {
                    self.previously_expired.remove(&peer.stable_id);
                } else {
                    let key_ok = peer_key_is_canonical
                        || (!is_wire_node && peer.node_key == broken_pristine);
                    let extended = !pristine.wire_expired
                        && key_ok
                        && same_key
                        && match (peer.node_key_expiry, pristine.expired_at_expiry) {
                            (Some(exp), Some(old_exp)) => {
                                exp > old_exp
                                    && exp > control_now
                                    && (!peer.expired
                                        || (!is_wire_node && peer.node_key == broken_pristine))
                            }
                            (Some(exp), None) => !peer.expired && exp > control_now,
                            (None, _) => false,
                        };
                    if extended {
                        self.local_expired_keys.remove(&pristine_canon);
                        let pristine = self
                            .previously_expired
                            .remove(&peer.stable_id)
                            .expect("checked present");
                        let mut peer = peer.clone();
                        peer.node_key = pristine.node_key;
                        peer.expired = false;
                        if peer.underlay_addresses.is_empty() {
                            peer.underlay_addresses = pristine.underlay_addresses;
                        }
                        if peer.derp_region.is_none() {
                            peer.derp_region = pristine.derp_region;
                        }
                        return Some(FlaggedPeer {
                            peer,
                            first_transition: true,
                        });
                    }
                    let already_sanitized = peer.expired
                        && peer.underlay_addresses.is_empty()
                        && peer.derp_region.is_none()
                        && peer.node_key == broken_pristine;
                    if is_wire_node
                        && peer.expired
                        && let Some(memo) = self.previously_expired.get_mut(&peer.stable_id)
                    {
                        memo.wire_expired = true;
                        memo.expired_at_expiry =
                            match (memo.expired_at_expiry, peer.node_key_expiry) {
                                (Some(old_exp), Some(new_exp)) => Some(old_exp.max(new_exp)),
                                (old_exp, new_exp) => old_exp.or(new_exp).or(Some(control_now)),
                            };
                    }
                    if already_sanitized {
                        return None;
                    }
                    let mut sanitized = peer.clone();
                    sanitized.expired = true;
                    sanitized.underlay_addresses.clear();
                    sanitized.derp_region = None;
                    sanitized.node_key = broken_pristine;
                    return Some(FlaggedPeer {
                        peer: sanitized,
                        first_transition: false,
                    });
                }
            }
            if peer_canon_contributory
                && let Some(&(latched_exp, _)) = self.local_expired_keys.get(&peer_canon)
            {
                let extended = !peer.expired
                    && peer_key_is_canonical
                    && match (peer.node_key_expiry, latched_exp) {
                        (Some(exp), Some(old_exp)) => exp > old_exp && exp > control_now,
                        (Some(exp), None) => exp > control_now,
                        (None, _) => false,
                    };
                if extended {
                    self.local_expired_keys.remove(&peer_canon);
                } else {
                    self.previously_expired
                        .entry(peer.stable_id.clone())
                        .or_insert_with(|| PristinePeer {
                            node_key: peer.node_key,
                            underlay_addresses: Vec::new(),
                            derp_region: None,
                            expired_at_expiry: latched_exp,
                            wire_expired: false,
                            wire_key_canon: None,
                        });
                    if peer.expired
                        && peer.underlay_addresses.is_empty()
                        && peer.derp_region.is_none()
                        && peer.node_key == broken_peer
                    {
                        return None;
                    }
                    let mut sanitized = peer.clone();
                    sanitized.expired = true;
                    sanitized.underlay_addresses.clear();
                    sanitized.derp_region = None;
                    sanitized.node_key = broken_peer;
                    return Some(FlaggedPeer {
                        peer: sanitized,
                        first_transition: false,
                    });
                }
            }
            if !peer.expired {
                return None;
            }
        }

        if peer.expired {
            let is_sanitized_input = peer.underlay_addresses.is_empty()
                && peer.derp_region.is_none()
                && peer.node_key == broken_peer;
            self.previously_expired
                .entry(peer.stable_id.clone())
                .and_modify(|memo| {
                    let memo_canon = canonical_bytes(memo.node_key);
                    let same_key = if is_wire_node {
                        peer_canon == memo_canon
                    } else {
                        peer.node_key == canonical_broken(memo.node_key) || peer_canon == memo_canon
                    };
                    if !same_key && peer_canon_contributory {
                        memo.node_key = peer.node_key;
                        memo.underlay_addresses.clear();
                        memo.derp_region = None;
                        memo.wire_expired = is_wire_node;
                        memo.wire_key_canon = is_wire_node.then_some(peer_canon);
                    } else if is_wire_node {
                        memo.wire_expired = true;
                        if peer_canon_contributory {
                            memo.wire_key_canon = Some(peer_canon);
                        }
                    }
                    if memo.wire_expired {
                        memo.expired_at_expiry =
                            match (memo.expired_at_expiry, peer.node_key_expiry) {
                                (Some(old_exp), Some(new_exp)) => Some(old_exp.max(new_exp)),
                                (old_exp, new_exp) => old_exp.or(new_exp).or(Some(control_now)),
                            };
                    }
                })
                .or_insert_with(|| PristinePeer {
                    node_key: peer.node_key,
                    underlay_addresses: Vec::new(),
                    derp_region: None,
                    expired_at_expiry: peer.node_key_expiry.or(Some(control_now)),
                    wire_expired: is_wire_node,
                    wire_key_canon: (is_wire_node && peer_canon_contributory).then_some(peer_canon),
                });
            if is_sanitized_input {
                return None;
            }
            let mut sanitized = peer.clone();
            sanitized.underlay_addresses.clear();
            sanitized.derp_region = None;
            sanitized.node_key = broken_peer;
            return Some(FlaggedPeer {
                peer: sanitized,
                first_transition: false,
            });
        }

        let mut first_transition = false;
        let mut broken_out = broken_peer;
        let mut latch_local: Option<([u8; 32], Option<DateTime<Utc>>)> = None;
        match self.previously_expired.entry(peer.stable_id.clone()) {
            std::collections::btree_map::Entry::Occupied(mut occ) => {
                let memo = occ.get_mut();
                let memo_canon = canonical_bytes(memo.node_key);
                let memo_broken = canonical_broken(memo.node_key);
                let same_key = if is_wire_node {
                    peer_canon == memo_canon
                } else {
                    peer.node_key == memo_broken || peer_canon == memo_canon
                };
                if same_key || !peer_canon_contributory {
                    memo.expired_at_expiry = match (memo.expired_at_expiry, peer.node_key_expiry) {
                        (Some(a), Some(b)) => Some(a.max(b)),
                        (a, b) => a.or(b),
                    };
                    if !memo.wire_expired {
                        if !peer.underlay_addresses.is_empty() {
                            memo.underlay_addresses = peer.underlay_addresses.clone();
                        }
                        if peer.derp_region.is_some() {
                            memo.derp_region = peer.derp_region;
                        }
                        if ts_keys::is_contributory_x25519_public(&memo_canon) {
                            latch_local = Some((memo_canon, memo.expired_at_expiry));
                        }
                    }
                    broken_out = memo_broken;
                } else {
                    *memo = PristinePeer {
                        node_key: peer.node_key,
                        underlay_addresses: peer.underlay_addresses.clone(),
                        derp_region: peer.derp_region,
                        expired_at_expiry: peer.node_key_expiry,
                        wire_expired: key_wire_latched,
                        wire_key_canon: (key_wire_latched && peer_canon_contributory)
                            .then_some(peer_canon),
                    };
                    if !key_wire_latched && peer_canon_contributory {
                        latch_local = Some((peer_canon, peer.node_key_expiry));
                    }
                    first_transition = !key_wire_latched;
                }
            }
            std::collections::btree_map::Entry::Vacant(vac) => {
                vac.insert(PristinePeer {
                    node_key: peer.node_key,
                    underlay_addresses: peer.underlay_addresses.clone(),
                    derp_region: peer.derp_region,
                    expired_at_expiry: peer.node_key_expiry,
                    wire_expired: key_wire_latched,
                    wire_key_canon: (key_wire_latched && peer_canon_contributory)
                        .then_some(peer_canon),
                });
                if !key_wire_latched && peer_canon_contributory {
                    latch_local = Some((peer_canon, peer.node_key_expiry));
                }
                first_transition = !key_wire_latched;
            }
        }
        if let Some((canon, exp)) = latch_local {
            self.latch_local_expired_key(canon, exp);
        }

        let mut peer = peer.clone();
        peer.expired = true;
        // Control clears these on an expired node; do it here too, as defence in depth against a
        // control server handing us an expired node that still looks live.
        peer.underlay_addresses.clear();
        peer.derp_region = None;
        // Break the key canonically on the initial transition (`[L-01]`).
        peer.node_key = broken_out;

        Some(FlaggedPeer {
            peer,
            first_transition,
        })
    }

    /// The soonest *future* key expiry across `peers` and `self_node` — Go `nextPeerExpiry`.
    ///
    /// The result is in **local** time (the caller's clock), so `next - local_now` is directly the
    /// delay to arm a timer for; see [`EXPIRY_TIMER_SLACK_SECS`] for the slack upstream adds on
    /// top. `None` when nothing is due to expire, i.e. every peer is tagged (no expiry), already
    /// expired, or already past its expiry without having been flagged.
    ///
    /// Two guards, both upstream's:
    /// - the delta-adjusted clock must not precede [`flag_expired_peers_epoch`], else `None`.
    /// - the answer is never before `local_now`. A local clock running *fast* relative to control
    ///   would otherwise produce a negative delay and a timer that fires immediately in a loop; in
    ///   that case the answer is floored at `local_now + `[`CLOCK_SKEW_EXPIRY_FLOOR_SECS`].
    #[must_use]
    pub fn next_peer_expiry<'a>(
        &self,
        peers: impl IntoIterator<Item = &'a Node>,
        self_node: Option<&Node>,
        local_now: DateTime<Utc>,
    ) -> Option<DateTime<Utc>> {
        let control_now = self.usable_control_now(local_now)?;

        let mut next: Option<DateTime<Utc>> = None;
        let mut consider = |node: &Node| {
            let Some(expiry) = node.node_key_expiry else {
                return; // tagged node: never expires
            };
            if node.expired {
                return;
            }
            let due = if expiry <= control_now {
                control_now
            } else {
                expiry
            };
            if next.is_none_or(|soonest| due < soonest) {
                next = Some(due);
            }
        };

        for peer in peers {
            consider(peer);
        }
        // Fire this timer for our own key expiry too, exactly as Go folds in `nm.SelfNode`.
        if let Some(self_node) = self_node {
            consider(self_node);
        }

        let next = next?;
        // Convert control-time `next` back to local wall-clock time when the effective clock runs
        // ahead of `local_now` (`effective_delta > 0`, including after backward wall-clock jumps
        // floored by the monotonic anchor `[M-01]`), so `next - local_now` fires on time rather than
        // late (`[M-08]`). When `effective_delta <= 0`, preserve upstream Go's floor check.
        let effective_delta = control_now - local_now;
        let next = if effective_delta > TimeDelta::zero() {
            next.checked_sub_signed(effective_delta)?
        } else {
            next
        };
        if next <= local_now {
            // The local clock is ahead of control's or the peer is already at/past expiry: push
            // it out so a timer built from it does not fire immediately in a tight loop.
            return Some(local_now + TimeDelta::seconds(CLOCK_SKEW_EXPIRY_FLOOR_SECS));
        }
        Some(next)
    }
}

#[cfg(test)]
mod tests {
    use alloc::{string::ToString, vec, vec::Vec};

    use chrono::{DateTime, TimeDelta, Utc};
    use ts_keys::NodePublicKey;

    use super::{CLOCK_SKEW_EXPIRY_FLOOR_SECS, ExpiryManager, MIN_CLOCK_DELTA_SECS};
    use crate::{
        Node,
        node::{StableId, tests::test_node},
    };

    /// A well-after-the-epoch "now" so the epoch guard is never the thing under test.
    fn now() -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).unwrap()
    }

    fn peer(stable_id: &str, key: u8, expiry: Option<DateTime<Utc>>) -> Node {
        let mut node = test_node();
        node.stable_id = StableId(stable_id.to_string());
        node.node_key = NodePublicKey::from([key; 32]);
        node.node_key_expiry = expiry;
        node.underlay_addresses = vec!["192.0.2.7:41641".parse().unwrap()];
        node.derp_region = Some(ts_derp::RegionId(core::num::NonZeroU32::new(2).unwrap()));
        node
    }

    #[test]
    fn flags_a_peer_whose_expiry_has_passed() {
        let mut em = ExpiryManager::new();
        let original_key = NodePublicKey::from([7u8; 32]);
        let p = peer("nOdE1", 7, Some(now() - TimeDelta::hours(1)));

        let flagged = em.flag_expired_peer(&p, now()).expect("peer is flagged");
        assert!(
            flagged.first_transition,
            "the first pass is the log-worthy one"
        );
        let p = flagged.peer;

        assert!(p.expired);
        assert!(p.underlay_addresses.is_empty());
        assert_eq!(p.derp_region, None);
        assert_eq!(
            p.node_key,
            ts_keys::node_public_with_bad_old_prefix(original_key)
        );
        // The peer is kept, not dropped: its identity is still resolvable so a caller can report
        // *why* it is unreachable.
        assert_eq!(p.stable_id, StableId("nOdE1".to_string()));
    }

    #[test]
    fn does_not_reflag_an_already_expired_peer() {
        let mut em = ExpiryManager::new();
        let p = peer("nOdE1", 7, Some(now() - TimeDelta::hours(1)));

        let flagged = em
            .flag_expired_peer(&p, now())
            .expect("peer is flagged")
            .peer;

        // Second pass over the peer we already rewrote: no change at all, so nothing is
        // re-installed and, in particular, the already-broken key is never broken a second time.
        assert_eq!(em.flag_expired_peer_from_patch(&flagged, now()), None);

        // Control restating the peer unflagged (every full netmap does) still has to be rewritten,
        // but is no longer a transition, so it is not reported a second time.
        let restated = em
            .flag_expired_peer(&p, now())
            .expect("a restated expired peer is rewritten again");
        assert!(restated.peer.expired);
        assert!(
            !restated.first_transition,
            "the log line appears once per episode, not once per netmap"
        );
    }

    /// `[H-02]`: A control-sent `Expired` peer carrying unbroken key or live reachability fields
    /// is sanitized once (`first_transition = false`, endpoints/DERP cleared, key broken); a second
    /// pass on the already-sanitized peer is a no-op (`None`).
    #[test]
    fn control_sent_expired_is_left_alone() {
        let mut em = ExpiryManager::new();
        let mut p = peer("nOdE1", 7, Some(now() - TimeDelta::hours(1)));
        p.expired = true;

        let sanitized = em
            .flag_expired_peer(&p, now())
            .expect("unsanitized wire-expired peer must be sanitized");
        assert!(!sanitized.first_transition);
        assert!(sanitized.peer.expired);
        assert!(sanitized.peer.underlay_addresses.is_empty());
        assert_eq!(sanitized.peer.derp_region, None);
        assert_eq!(
            sanitized.peer.node_key,
            ts_keys::node_public_with_bad_old_prefix(p.node_key)
        );
        assert_eq!(em.flag_expired_peer(&sanitized.peer, now()), None);
    }

    /// The negative case the bead calls out: a tagged node has no expiry at all and is never
    /// flagged, however far the clock moves.
    #[test]
    fn a_peer_with_no_expiry_is_never_flagged() {
        let mut em = ExpiryManager::new();
        let p = peer("tAgGeD", 7, None);

        assert_eq!(em.flag_expired_peer(&p, now()), None);
        assert_eq!(
            em.flag_expired_peer(&p, now() + TimeDelta::days(3650)),
            None
        );
        assert!(!p.expired);
        assert_eq!(em.next_peer_expiry([&p], None, now()), None);
    }

    #[test]
    fn a_future_expiry_is_not_flagged() {
        let mut em = ExpiryManager::new();
        let p = peer("nOdE1", 7, Some(now() + TimeDelta::hours(1)));

        assert_eq!(em.flag_expired_peer(&p, now()), None);
    }

    /// Control extending a peer's expiry (e.g. a `PeersChangedPatch` that restates only
    /// `KeyExpiry`) must give the peer its real node key back, not leave it permanently broken.
    #[test]
    fn extending_the_expiry_restores_the_pristine_key() {
        let mut em = ExpiryManager::new();
        let original_key = NodePublicKey::from([7u8; 32]);
        let p = peer("nOdE1", 7, Some(now() - TimeDelta::hours(1)));
        let mut p = em
            .flag_expired_peer(&p, now())
            .expect("peer is flagged")
            .peer;
        assert_ne!(p.node_key, original_key);

        p.node_key_expiry = Some(now() + TimeDelta::days(30));
        let p = em
            .flag_expired_peer_from_patch(&p, now())
            .expect("peer is un-flagged")
            .peer;

        assert!(!p.expired);
        assert_eq!(p.node_key, original_key);
    }

    /// The key alone does not make a recovered peer reachable. Flagging clears the peer's
    /// direct-path candidates and its home DERP, and an expiry-extending `PeerChange` restates
    /// neither — so unless they are put back too, the peer comes back with a usable key and nowhere
    /// to send. Upstream never has to: it rewrites a netmap derived from a pristine peer store.
    #[test]
    fn extending_the_expiry_restores_the_routing_fields() {
        let mut em = ExpiryManager::new();
        let live = peer("nOdE1", 7, Some(now() - TimeDelta::hours(1)));
        let flagged = em
            .flag_expired_peer(&live, now())
            .expect("peer is flagged")
            .peer;
        assert!(flagged.underlay_addresses.is_empty());
        assert_eq!(flagged.derp_region, None);

        // Control extends the expiry and says nothing else — the shape of a `PeerChange` that
        // carries only `KeyExpiry`.
        let mut extended = flagged;
        extended.node_key_expiry = Some(now() + TimeDelta::days(30));
        let recovered = em
            .flag_expired_peer_from_patch(&extended, now())
            .expect("peer is un-flagged")
            .peer;

        assert!(!recovered.expired);
        assert_eq!(
            recovered.underlay_addresses, live.underlay_addresses,
            "the peer's direct candidates come back with it"
        );
        assert_eq!(
            recovered.derp_region, live.derp_region,
            "and so does its home DERP route"
        );
    }

    /// The restore must not clobber. If the same update that extends the expiry also carries fresh
    /// endpoints or a new home DERP, control's word is newer than anything we memoized at flagging
    /// time and has to survive.
    #[test]
    fn a_restated_route_beats_the_memo() {
        let mut em = ExpiryManager::new();
        let live = peer("nOdE1", 7, Some(now() - TimeDelta::hours(1)));
        let flagged = em
            .flag_expired_peer(&live, now())
            .expect("peer is flagged")
            .peer;

        let fresh_endpoint: core::net::SocketAddr = "198.51.100.4:41641".parse().unwrap();
        let fresh_derp = ts_derp::RegionId(core::num::NonZeroU32::new(9).unwrap());
        let mut extended = flagged;
        extended.node_key_expiry = Some(now() + TimeDelta::days(30));
        extended.underlay_addresses = vec![fresh_endpoint];
        extended.derp_region = Some(fresh_derp);

        let recovered = em
            .flag_expired_peer_from_patch(&extended, now())
            .expect("peer is un-flagged")
            .peer;

        assert_eq!(recovered.underlay_addresses, vec![fresh_endpoint]);
        assert_eq!(recovered.derp_region, Some(fresh_derp));
    }

    /// The boundary, pinned in both directions because the two functions in this module genuinely
    /// disagree at it — and so do the upstream functions they port.
    ///
    /// `flagExpiredPeers` skips a peer whose `KeyExpiry().After(controlNow)`, so an expiry landing
    /// exactly on control's clock **is** expired; `nextPeerExpiry` skips one whose
    /// `KeyExpiry().Before(controlNow)`, so the same instant is *not* in the past there. The order
    /// of operations makes the disagreement unobservable — the flagging pass runs first and marks
    /// the peer, and `next_peer_expiry` then skips it on `expired` — but a peer that reached
    /// `next_peer_expiry` unflagged would report an already-due event, exactly as upstream does.
    #[test]
    fn key_expiry_exactly_at_control_now_is_expired() {
        let mut em = ExpiryManager::new();
        let p = peer("nOdE1", 7, Some(now()));

        let flagged = em
            .flag_expired_peer(&p, now())
            .expect("expiry == control's now is expired, matching Go's `After`");
        assert!(flagged.peer.expired);

        // The same instant is clamped and floored to `local_now + CLOCK_SKEW_EXPIRY_FLOOR_SECS`
        // so an unflagged peer cannot spin a 0ms timer loop; a flagged one is skipped outright.
        let em = ExpiryManager::new();
        assert_eq!(
            em.next_peer_expiry([&p], None, now()),
            Some(now() + TimeDelta::seconds(CLOCK_SKEW_EXPIRY_FLOOR_SECS))
        );
        assert_eq!(
            em.next_peer_expiry([&flagged.peer], None, now()),
            None,
            "the flagged peer is skipped, so no timer is armed for an event already handled"
        );
    }

    /// `[H-02]`: A pre-epoch `ControlTime` (2001) is rejected outright so a compromised control
    /// server cannot disable expiry on a post-epoch host; when `local_now` itself is pre-epoch
    /// (e.g. an RTC-less device before NTP sync), expiry stays paused.
    #[test]
    fn a_vast_backwards_clock_jump_flags_nothing() {
        let mut em = ExpiryManager::new();
        let pre_epoch = DateTime::from_timestamp(1_000_000_000, 0).unwrap();
        em.on_control_time(pre_epoch, now());
        assert_eq!(em.clock_delta(), TimeDelta::zero());

        let p = peer("nOdE1", 7, Some(now() - TimeDelta::hours(1)));
        assert!(em.flag_expired_peer(&p, now()).is_some());

        // Already-expired peer stays sanitized even if local clock jumps pre-epoch (`[H-02]`),
        // whereas a fresh pre-NTP boot before any peer was flagged still skips expiry checks.
        assert!(
            em.flag_expired_peer(&p, pre_epoch)
                .is_some_and(|fp| fp.peer.expired)
        );
        assert_eq!(ExpiryManager::new().flag_expired_peer(&p, pre_epoch), None);
        let future = peer("nOdE2", 8, Some(now() + TimeDelta::hours(1)));
        assert_eq!(em.next_peer_expiry([&future], None, pre_epoch), None);
    }

    #[test]
    fn a_small_control_time_offset_is_ignored() {
        let mut em = ExpiryManager::new();
        let delta = em.on_control_time(now() + TimeDelta::seconds(MIN_CLOCK_DELTA_SECS), now());

        assert_eq!(delta, TimeDelta::zero());
        assert_eq!(em.control_now(now()), now());
    }

    #[test]
    fn a_large_control_time_offset_shifts_every_comparison() {
        let mut em = ExpiryManager::new();
        let skew = TimeDelta::hours(2);
        assert_eq!(em.on_control_time(now() + skew, now()), skew);

        // Local time says the key expires in an hour; control's clock says it went an hour ago.
        let p = peer("nOdE1", 7, Some(now() + TimeDelta::hours(1)));
        let p = em
            .flag_expired_peer(&p, now())
            .expect("expired against control's clock");
        assert!(p.peer.expired);
    }

    /// A later `ControlTime` that agrees with the local clock clears a previously stored skew.
    #[test]
    fn a_corrected_control_time_clears_the_delta() {
        let mut em = ExpiryManager::new();
        em.on_control_time(now() + TimeDelta::hours(2), now());
        assert_ne!(em.clock_delta(), TimeDelta::zero());

        em.on_control_time(now(), now());
        assert_eq!(em.clock_delta(), TimeDelta::zero());
    }

    #[test]
    fn next_peer_expiry_picks_the_soonest_future_expiry() {
        let em = ExpiryManager::new();
        let soon = now() + TimeDelta::minutes(5);
        let peers: Vec<Node> = vec![
            peer("a", 1, Some(now() + TimeDelta::hours(4))),
            peer("b", 2, Some(soon)),
            peer("c", 3, None),
        ];

        assert_eq!(em.next_peer_expiry(peers.iter(), None, now()), Some(soon));
    }

    #[test]
    fn next_peer_expiry_skips_expired_and_floors_past_unflagged_peers() {
        let em = ExpiryManager::new();
        let t = now();
        let mut flagged = peer("a", 1, Some(t - TimeDelta::hours(1)));
        flagged.expired = true;
        // Flagged expired peer is skipped; unflagged past-due peer is clamped and floored.
        assert_eq!(em.next_peer_expiry([&flagged], None, t), None);
        let stale = peer("b", 2, Some(t - TimeDelta::minutes(1)));
        assert_eq!(
            em.next_peer_expiry([&flagged, &stale], None, t),
            Some(t + TimeDelta::seconds(CLOCK_SKEW_EXPIRY_FLOOR_SECS)),
            "unflagged past-due peer must schedule floored retry instead of being skipped"
        );
    }

    #[test]
    fn next_peer_expiry_folds_in_the_self_node() {
        let em = ExpiryManager::new();
        let t = now();
        let self_expiry = t + TimeDelta::minutes(2);
        let self_node = peer("self", 9, Some(self_expiry));
        let p = peer("a", 1, Some(t + TimeDelta::hours(4)));

        assert_eq!(
            em.next_peer_expiry([&p], Some(&self_node), t),
            Some(self_expiry)
        );

        // An already-flagged self expiry is skipped, leaving the peer's.
        let mut expired_self = peer("self", 9, Some(t - TimeDelta::minutes(2)));
        expired_self.expired = true;
        assert_eq!(
            em.next_peer_expiry([&p], Some(&expired_self), t),
            p.node_key_expiry
        );
    }

    /// The local clock running fast makes a genuinely-future control-time expiry look past. Go
    /// floors the answer instead of returning a negative delay that spins the timer.
    #[test]
    fn next_peer_expiry_floors_a_clock_skewed_answer() {
        let mut em = ExpiryManager::new();
        // Control is two hours behind us, so an expiry 30 minutes out in control time is 90
        // minutes in our past.
        em.on_control_time(now() - TimeDelta::hours(2), now());
        let p = peer("a", 1, Some(now() - TimeDelta::minutes(90)));

        assert_eq!(
            em.next_peer_expiry([&p], None, now()),
            Some(now() + TimeDelta::seconds(CLOCK_SKEW_EXPIRY_FLOOR_SECS))
        );
    }

    #[test]
    fn extreme_max_utc_control_time_never_panics_on_subsequent_ticks() {
        let mut em = ExpiryManager::new();
        let t0 = now();
        em.on_control_time(DateTime::<Utc>::MAX_UTC, t0);
        let t1 = t0 + TimeDelta::seconds(5);
        let p = peer("a", 1, Some(t1 + TimeDelta::minutes(10)));
        assert_eq!(
            em.next_peer_expiry([&p], None, t1),
            Some(t1 + TimeDelta::minutes(10))
        );
    }

    #[test]
    fn m08_next_peer_expiry_subtracts_positive_clock_delta_and_retain_peers_prunes() {
        let mut em = ExpiryManager::new();
        let t0 = now();
        // Local clock is 1 hour BEHIND control (`clock_delta = +1h`).
        em.on_control_time(t0 + TimeDelta::hours(1), t0);
        // Peer expires in 5 minutes according to control (`t0 + 1h05m` control-time == `t0 + 5m` local-time).
        let p = peer("lagging", 1, Some(t0 + TimeDelta::minutes(65)));
        assert_eq!(
            em.next_peer_expiry([&p], None, t0),
            Some(t0 + TimeDelta::minutes(5)),
            "[M-08] positive clock_delta must convert control-time expiry to local wall-clock time"
        );

        let expired_p = peer("gone", 2, Some(t0 + TimeDelta::minutes(30)));
        assert!(em.flag_expired_peer(&expired_p, t0).is_some());
        assert_eq!(em.previously_expired.len(), 1);
        em.retain_peers(|id| id.0 != "gone");
        assert!(em.previously_expired.is_empty());
    }

    #[test]
    fn h01_backward_step_walk_rejected_and_wire_expired_sanitized_without_expiry() {
        let mut em = ExpiryManager::new();
        let t0 = now();
        em.on_control_time(t0, t0);
        // Repeated -599s steps must not pull the high-water anchor backward past the 600s window.
        for i in 1..=10 {
            let stepped = t0 - TimeDelta::seconds(599 * i);
            em.on_control_time(stepped, t0);
        }
        assert!(
            em.control_now(t0) >= t0 - TimeDelta::seconds(600),
            "control_time_anchor must remain a monotonic high-water mark"
        );

        // Wire-expired peer with `node_key_expiry: None` or future expiry must still be sanitized.
        let mut wire_exp_none = peer("w-none", 3, None);
        wire_exp_none.expired = true;
        wire_exp_none.derp_region = Some(ts_derp::RegionId(core::num::NonZeroU32::new(1).unwrap()));
        let san_none = em
            .flag_expired_peer(&wire_exp_none, t0)
            .expect("wire-expired peer with None expiry must be sanitized");
        assert!(san_none.peer.expired);
        assert!(san_none.peer.derp_region.is_none());
        assert!(san_none.peer.underlay_addresses.is_empty());
        assert_ne!(san_none.peer.node_key, wire_exp_none.node_key);

        let mut wire_exp_future = peer("w-fut", 4, Some(t0 + TimeDelta::hours(2)));
        wire_exp_future.expired = true;
        wire_exp_future.derp_region =
            Some(ts_derp::RegionId(core::num::NonZeroU32::new(2).unwrap()));
        let san_fut = em
            .flag_expired_peer(&wire_exp_future, t0)
            .expect("wire-expired peer with future expiry must be sanitized");
        assert!(san_fut.peer.expired);
        assert!(san_fut.peer.derp_region.is_none());
        assert_ne!(san_fut.peer.node_key, wire_exp_future.node_key);

        // Locally expired peer cannot be resurrected by a backward clock jump or unchanged expiry.
        let mut em_local = ExpiryManager::new();
        let orig_exp = t0 - TimeDelta::minutes(5);
        let local_p = peer("loc", 5, Some(orig_exp));
        let flagged = em_local.flag_expired_peer(&local_p, t0).unwrap();
        let mut same_exp = flagged.peer.clone();
        same_exp.node_key_expiry = Some(orig_exp);
        assert!(
            em_local
                .flag_expired_peer_from_patch(&same_exp, orig_exp - TimeDelta::seconds(1))
                .is_none()
        );

        // Strict expiry extension restores the pristine peer.
        let mut extended = flagged.peer;
        extended.node_key_expiry = Some(t0 + TimeDelta::hours(1));
        let restored = em_local
            .flag_expired_peer_from_patch(&extended, t0)
            .expect("strict expiry extension must restore peer");
        assert!(!restored.peer.expired);
        assert_eq!(restored.peer.node_key, local_p.node_key);
    }

    #[test]
    fn h01_m01_wire_expired_non_resurrection_none_expiry_and_monotonic_local_floor() {
        let mut em = ExpiryManager::new();
        let t0 = now();
        em.on_control_time(t0, t0);

        // Pass 1: wire-expired peer with a past expiry is sanitized and memoized as `wire_expired`.
        let orig_exp = t0 - TimeDelta::minutes(10);
        let mut wp = peer("wire-exp", 11, Some(orig_exp));
        wp.expired = true;
        wp.derp_region = Some(ts_derp::RegionId(core::num::NonZeroU32::new(1).unwrap()));
        let san1 = em
            .flag_expired_peer(&wp, t0)
            .expect("pass 1 must sanitize wire-expired peer");
        assert!(san1.peer.expired);
        assert_ne!(san1.peer.node_key, wp.node_key);

        // Pass 2: unflagged/future expiry without key rotation must NOT resurrect a wire-expired peer.
        let mut restated_future = san1.peer.clone();
        restated_future.node_key_expiry = Some(t0 + TimeDelta::hours(1));
        assert!(
            em.flag_expired_peer(&restated_future, t0).is_none(),
            "wire-expired peer must not be resurrected by future expiry alone"
        );
        restated_future.expired = false;
        let resan = em
            .flag_expired_peer(&restated_future, t0)
            .expect("unflagging restated wire-expired peer must re-sanitize");
        assert!(resan.peer.expired);
        assert!(resan.peer.derp_region.is_none());

        // `(None, _)` must never restore a locally expired peer.
        let mut em_none = ExpiryManager::new();
        let lp = peer("loc-none", 12, Some(orig_exp));
        let fl = em_none.flag_expired_peer(&lp, t0).unwrap();
        let mut cleared_exp = fl.peer.clone();
        cleared_exp.node_key_expiry = None;
        assert!(
            em_none.flag_expired_peer(&cleared_exp, t0).is_none(),
            "clearing node_key_expiry to None must not resurrect locally expired peer"
        );

        // Backward local wall-clock jump must stay floored on the monotonic anchor (`[M-01]`).
        let mut em_clock = ExpiryManager::new();
        em_clock.on_control_time(t0, t0);
        let jumped_back = t0 - TimeDelta::hours(2);
        let floored = em_clock.control_now(jumped_back);
        assert!(
            floored >= t0,
            "control_now must floor backward local wall-clock step at anchor: {floored} < {t0}"
        );

        // Initial ControlTime below min floor or >30d behind sane local clock is rejected (`[H-01]`, `[M-02]`).
        let mut em_floor = ExpiryManager::new();
        em_floor.set_min_control_time_floor(t0);
        assert_eq!(
            em_floor.on_control_time(t0 - TimeDelta::seconds(1), t0),
            TimeDelta::zero()
        );
        assert!(em_floor.control_time_anchor.is_none());
        let mut em_far = ExpiryManager::new();
        assert_eq!(
            em_far.on_control_time(t0 - TimeDelta::days(31), t0),
            TimeDelta::zero()
        );
        assert!(em_far.control_time_anchor.is_none());

        // Wire-expired peer is sanitized even when control_now is unusable (`[H-01]`).
        let mut em_unusable = ExpiryManager::new();
        let mut wp = peer("wire-unusable", 15, None);
        wp.expired = true;
        let san = em_unusable
            .flag_expired_peer(&wp, crate::flag_expired_peers_epoch() - TimeDelta::days(1))
            .expect("wire-expired peer must sanitize even with unusable clock");
        assert!(san.peer.expired);
        assert!(san.peer.underlay_addresses.is_empty());
        assert!(san.peer.derp_region.is_none());
    }

    #[test]
    fn h02_clock_jump_floor_unusable_and_patch_non_latch_regressions() {
        use std::time::{Duration, Instant};

        let t0 = chrono::DateTime::parse_from_rfc3339("2026-06-01T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mono0 = Instant::now();

        // 1. Backward-then-forward local wall-clock jump must NOT inflate control_now.
        let mut em = ExpiryManager::new();
        em.on_control_time_at(t0, t0, mono0);
        em.on_control_time_at(
            t0 + TimeDelta::seconds(5),
            t0 - TimeDelta::hours(1),
            mono0 + Duration::from_secs(5),
        );
        let after_recover =
            em.control_now_at(t0 + TimeDelta::seconds(10), mono0 + Duration::from_secs(10));
        assert!(
            after_recover <= t0 + TimeDelta::seconds(15),
            "backward-then-forward wall-clock jump inflated control_now: {after_recover}"
        );

        // 2. Two-packet min_control_time_floor bypass must be rejected.
        let mut em_floor = ExpiryManager::new();
        em_floor.set_min_control_time_floor(t0);
        let rolled_back_local = t0 - TimeDelta::days(9);
        em_floor.on_control_time_at(t0 + TimeDelta::hours(2), rolled_back_local, mono0);
        em_floor.on_control_time_at(
            rolled_back_local,
            rolled_back_local,
            mono0 + Duration::from_secs(1),
        );
        assert!(
            em_floor.control_now_at(rolled_back_local, mono0 + Duration::from_secs(1)) >= t0,
            "two-packet bypass must not push control_now below persisted min_control_time_floor"
        );

        // 3. Unusable clock keeps a previously expired peer sanitized even when wire expired == false.
        let mut em_keep = ExpiryManager::new();
        let exp = t0 - TimeDelta::minutes(5);
        let lp = peer("keep-exp", 30, Some(exp));
        let sanitized = em_keep.flag_expired_peer(&lp, t0).unwrap();
        let mut unflagged = sanitized.peer.clone();
        unflagged.expired = false;
        unflagged.node_key = lp.node_key;
        let resan = em_keep
            .flag_expired_peer(
                &unflagged,
                crate::flag_expired_peers_epoch() - TimeDelta::days(1),
            )
            .expect("previously expired peer must stay sanitized while clock is unusable");
        assert!(resan.peer.expired);
        assert!(resan.peer.underlay_addresses.is_empty());

        // 4. `bad01(K) -> K` preserves wire_expired latch.
        let mut em_bad = ExpiryManager::new();
        let mut wp = peer("bad-wire", 31, Some(t0 + TimeDelta::hours(2)));
        wp.expired = true;
        let ws = em_bad.flag_expired_peer(&wp, t0).unwrap();
        assert!(ws.peer.expired);
        let mut restored = wp.clone();
        restored.expired = false;
        let kept = em_bad
            .flag_expired_peer(&restored, t0)
            .expect("restoring original key K after bad01(K) must not clear wire_expired");
        assert!(kept.peer.expired);

        // 5. `flag_expired_peer_from_patch` must NOT latch wire_expired so later extension restores.
        let mut em_patch = ExpiryManager::new();
        let pp = peer("patch-local", 32, Some(t0 - TimeDelta::minutes(1)));
        let patch_san = em_patch
            .flag_expired_peer_from_patch(&pp, t0)
            .expect("past-expiry patch peer must sanitize");
        assert!(patch_san.peer.expired);
        let mut extended = patch_san.peer.clone();
        extended.node_key_expiry = Some(t0 + TimeDelta::hours(1));
        let restored_patch = em_patch
            .flag_expired_peer_from_patch(&extended, t0)
            .expect("extending expiry on patch-sanitized peer must restore it");
        assert!(!restored_patch.peer.expired);
        assert_eq!(restored_patch.peer.node_key, pp.node_key);
    }

    #[test]
    fn h01_h02_h03_floor_enforced_in_now_and_noncanonical_key_cannot_resurrect() {
        use std::time::{Duration, Instant};

        let t0 = chrono::DateTime::parse_from_rfc3339("2026-07-01T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mono0 = Instant::now();

        // `[H-01]`: control_now_at & usable_control_now_at must enforce min_control_time_floor even
        // when local clock is pre-epoch or behind floor.
        let mut em = ExpiryManager::new();
        em.set_min_control_time_floor_at(t0, mono0);
        let pre_epoch = DateTime::from_timestamp(1_000_000_000, 0).unwrap();
        assert!(em.control_now_at(pre_epoch, mono0) >= t0);
        assert!(
            em.usable_control_now_at(pre_epoch, mono0)
                .is_some_and(|now| now >= t0)
        );
        // Raw floor comparison (not floor + elapsed) allows legitimate sample at floor + 1s after 20s.
        let accepted = em.on_control_time_at(
            t0 + TimeDelta::seconds(1),
            t0,
            mono0 + Duration::from_secs(20),
        );
        assert_eq!(accepted, TimeDelta::zero());
        assert!(em.control_time_anchor.is_some());

        // `[H-02]`: non-canonical encoding of the same X25519 key (high bit set) must NOT clear
        // `previously_expired` or resurrect a wire-expired peer.
        let mut em_k = ExpiryManager::new();
        let valid_k = ts_keys::NodePrivateKey::random().public_key();
        let mut wp = peer("noncanon", 41, Some(t0 - TimeDelta::minutes(5)));
        wp.node_key = valid_k;
        wp.expired = true;
        let san = em_k.flag_expired_peer(&wp, t0).unwrap();
        assert!(san.peer.expired);

        let mut high_bit_bytes = valid_k.to_bytes();
        high_bit_bytes[31] |= 0x80;
        let mut spoof = wp.clone();
        spoof.expired = false;
        spoof.node_key = NodePublicKey::from(high_bit_bytes);
        let still_exp = em_k
            .flag_expired_peer(&spoof, t0)
            .expect("non-canonical key alias must remain expired and sanitized");
        assert!(still_exp.peer.expired);
        assert!(still_exp.peer.underlay_addresses.is_empty());

        // `[H-03]`: low-order key `[0u8; 32]` cannot resurrect a wire-expired peer either.
        let mut zero_spoof = wp;
        zero_spoof.expired = false;
        zero_spoof.node_key = NodePublicKey::from([0u8; 32]);
        let still_exp2 = em_k
            .flag_expired_peer(&zero_spoof, t0)
            .expect("low-order key must not clear wire-expired latch");
        assert!(still_exp2.peer.expired);
    }

    #[test]
    fn h02_h03_l01_key_latch_monotonic_floor_suspend_and_canonical_broken() {
        use super::canonical_broken;
        use std::time::{Duration, Instant};

        let t0 = chrono::DateTime::parse_from_rfc3339("2026-07-01T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mono0 = Instant::now();

        // `[H-02]`: wire-expired key latch survives `StableId` rotation and `retain_peers`.
        let mut em = ExpiryManager::new();
        let valid_k = ts_keys::NodePrivateKey::random().public_key();
        let mut wp = peer("wire-old", 51, Some(t0 - TimeDelta::minutes(5)));
        wp.node_key = valid_k;
        wp.expired = true;
        drop(em.flag_expired_peer(&wp, t0));
        em.retain_peers(|_| false);
        let mut rotated = peer("wire-new", 52, Some(t0 + TimeDelta::hours(24)));
        rotated.node_key = valid_k;
        rotated.expired = false;
        let res = em
            .flag_expired_peer(&rotated, t0)
            .expect("wire-expired key must stay latched across StableId rotation");
        assert!(res.peer.expired);
        assert_eq!(res.peer.node_key, canonical_broken(valid_k));

        // `[L-01]`: initial local-expiry transition emits canonical broken key even if wire key
        // had non-canonical high bit set.
        let mut em_l01 = ExpiryManager::new();
        let mut raw = ts_keys::NodePrivateKey::random().public_key().to_bytes();
        raw[31] |= 0x80;
        let mut lp = peer("local-nc", 53, Some(t0 - TimeDelta::minutes(1)));
        lp.node_key = NodePublicKey::from(raw);
        let flagged = em_l01.flag_expired_peer(&lp, t0).unwrap();
        assert_eq!(flagged.peer.node_key, canonical_broken(lp.node_key));

        // `[H-03]`: `effective_min_floor_at` advances monotonically (rejects stale `ControlTime`
        // equal to initial floor after >600s uptime) and suspend/sleep wall-clock jump advances
        // `control_now_at`.
        let mut em_f = ExpiryManager::new();
        em_f.set_min_control_time_floor_at(t0, mono0);
        let after_1h = mono0 + Duration::from_secs(3600);
        assert_eq!(
            em_f.effective_min_floor_at(after_1h, false),
            Some(t0 + TimeDelta::seconds(3600))
        );
        em_f.on_control_time_at(t0, t0, after_1h);
        assert!(em_f.control_time_anchor.is_none());

        let mut em_sleep = ExpiryManager::new();
        em_sleep.on_control_time_at(t0 + TimeDelta::seconds(100), t0, mono0);
        let woken_wall = t0 + TimeDelta::hours(2);
        assert!(em_sleep.control_now_at(woken_wall, mono0 + Duration::from_secs(5)) >= woken_wall);
    }

    #[test]
    fn post_b654850_full32_latch_local_latch_cap_forward_bounds_and_boottime() {
        use super::{MAX_LATCHED_EXPIRED_KEYS, canonical_broken};
        use std::time::{Duration, Instant};

        let t0 = chrono::DateTime::parse_from_rfc3339("2026-07-01T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let pre_epoch = chrono::DateTime::parse_from_rfc3339("1970-01-01T00:00:10Z")
            .unwrap()
            .with_timezone(&Utc);
        let mono0 = Instant::now();

        // Full 32-byte wire_expired_keys: two keys sharing the same broken prefix do not collide.
        let mut em = ExpiryManager::new();
        let mut k1 = ts_keys::NodePrivateKey::random().public_key().to_bytes();
        let mut k2 = k1;
        k2[0] ^= 0x01;
        k1[31] &= 0x7f;
        k2[31] &= 0x7f;
        let k1 = NodePublicKey::from(k1);
        let k2 = NodePublicKey::from(k2);
        assert_eq!(canonical_broken(k1), canonical_broken(k2));
        let mut p1 = peer("c1", 60, Some(t0 - TimeDelta::minutes(5)));
        p1.node_key = k1;
        p1.expired = true;
        drop(em.flag_expired_peer(&p1, t0));
        let mut p2 = peer("c2", 61, Some(t0 + TimeDelta::hours(24)));
        p2.node_key = k2;
        assert!(
            em.flag_expired_peer(&p2, t0).is_none(),
            "unrelated key sharing broken 48-bit prefix must not inherit wire-expired latch"
        );

        // Local-expired key latch survives StableId rotation and retain_peers.
        let lk = ts_keys::NodePrivateKey::random().public_key();
        let mut lp = peer("loc-old", 62, Some(t0 - TimeDelta::minutes(2)));
        lp.node_key = lk;
        assert!(em.flag_expired_peer(&lp, t0).is_some());
        em.retain_peers(|_| false);
        let mut lp_rot = peer("loc-new", 63, Some(t0 - TimeDelta::minutes(2)));
        lp_rot.node_key = lk;
        let re_flagged = em.flag_expired_peer(&lp_rot, t0).unwrap();
        assert!(re_flagged.peer.expired);

        // Cap pins keys present in `previously_expired`.
        let mut p_pin = peer("pinned", 64, Some(t0 - TimeDelta::minutes(1)));
        let k_pin = ts_keys::NodePrivateKey::random().public_key();
        p_pin.node_key = k_pin;
        p_pin.expired = true;
        drop(em.flag_expired_peer(&p_pin, t0));
        for i in 0..(MAX_LATCHED_EXPIRED_KEYS + 32) {
            let mut raw = [0x11u8; 32];
            raw[0..8].copy_from_slice(&(i as u64).to_le_bytes());
            raw[31] &= 0x7f;
            em.latch_wire_expired_key(NodePublicKey::from(raw));
        }
        assert_eq!(em.wire_expired_keys.len(), MAX_LATCHED_EXPIRED_KEYS);
        assert!(
            em.wire_expired_keys
                .contains(&super::canonical_bytes(k_pin))
        );

        // Pre-NTP non-rolling +24h cap rejects ratcheting forward frames; boottime advances across suspend.
        let mut em_bt = ExpiryManager::new();
        em_bt.on_control_time_with_boottime(t0, pre_epoch, mono0, Some(Duration::from_secs(10)));
        em_bt.on_control_time_with_boottime(
            t0 + TimeDelta::hours(20),
            pre_epoch,
            mono0 + Duration::from_secs(1),
            Some(Duration::from_secs(11)),
        );
        // Second +20h jump from new anchor exceeds origin + 24h (+40h > +24h) and must be ignored.
        em_bt.on_control_time_with_boottime(
            t0 + TimeDelta::hours(40),
            pre_epoch,
            mono0 + Duration::from_secs(2),
            Some(Duration::from_secs(12)),
        );
        let after_suspend = em_bt.control_now_with_boottime(
            pre_epoch,
            mono0 + Duration::from_secs(5),
            Some(Duration::from_secs(10 + 7200)),
        );
        assert!(
            after_suspend >= t0 + TimeDelta::hours(20) + TimeDelta::seconds(7190)
                && after_suspend < t0 + TimeDelta::hours(30),
            "unexpected boottime-adjusted time: {after_suspend}"
        );
    }

    #[test]
    fn post_93fc38e_non_canonical_latch_patch_broken_fifo_and_past_due_timer() {
        let mut em = ExpiryManager::new();
        let t0 = now();
        let raw_k = ts_keys::NodePrivateKey::random().public_key().to_bytes();
        let mut non_canon_k = raw_k;
        non_canon_k[31] |= 0x80;
        let mut p_wire = peer("nc-wire", 70, Some(t0 - TimeDelta::minutes(1)));
        p_wire.node_key = NodePublicKey::from(non_canon_k);
        p_wire.expired = true;
        drop(em.flag_expired_peer(&p_wire, t0));
        let mut p_canon = peer("nc-canon", 71, Some(t0 + TimeDelta::hours(2)));
        p_canon.node_key = NodePublicKey::from(raw_k);
        assert!(
            em.flag_expired_peer(&p_canon, t0).unwrap().peer.expired,
            "non-canonical wire-expired key must latch canonical key"
        );

        // Local-expired key latch applies on PeersChangedPatch (`is_wire_node == false`),
        // even after `retain_peers` drops `previously_expired`, while rejecting non-extended expiry.
        let lk = ts_keys::NodePrivateKey::random().public_key();
        let mut p_loc = peer("loc-patch", 72, Some(t0 - TimeDelta::minutes(5)));
        p_loc.node_key = lk;
        assert!(em.flag_expired_peer(&p_loc, t0).unwrap().peer.expired);
        em.retain_peers(|_| false);
        let mut p_patch = peer("loc-patch-2", 72, Some(t0 - TimeDelta::minutes(5)));
        p_patch.node_key = lk;
        assert!(
            em.flag_expired_peer_from_patch(&p_patch, t0)
                .unwrap()
                .peer
                .expired
        );

        // Contributory key sharing last 26 bytes with a wire-expired key must NOT hit wire_expired_broken.
        let mut same_tail = raw_k;
        same_tail[0] ^= 0x01;
        same_tail[31] &= 0x7f;
        let mut p_tail = peer("bad-look", 73, Some(t0 + TimeDelta::hours(2)));
        p_tail.node_key = NodePublicKey::from(same_tail);
        assert!(em.flag_expired_peer_from_patch(&p_tail, t0).is_none());

        // Unflagged past-due peer returns floored retry instead of None.
        let unflagged_past = peer("past", 74, Some(t0 - TimeDelta::seconds(30)));
        assert_eq!(
            em.next_peer_expiry([&unflagged_past], None, t0),
            Some(t0 + TimeDelta::seconds(CLOCK_SKEW_EXPIRY_FLOOR_SECS))
        );
    }
}
