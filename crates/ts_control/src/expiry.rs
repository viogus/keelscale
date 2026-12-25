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
    collections::{BTreeMap, BTreeSet, VecDeque},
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
    /// Original 32-byte cofactor-invariant X25519 identifier so torsion variants `P + T_i` match
    /// the same latched/pinned peer identity even though `node_key` may store `bad01...` (`[H-02]`).
    key_cofactor_id: Option<[u8; 32]>,
    /// Monotonic generation tag for non-`wire_expired` O(1) eviction (`non_wire_pristine_order`).
    pristine_gen: u64,
}

type LocalExpiredEntry = (Option<DateTime<Utc>>, [u8; 32], u64);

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

    /// Most recently accepted `(local_now, mono_now, boot_now)` pair used to floor `local_now`
    /// monotonically across both wall-clock rollbacks and Linux suspend (`[M-01]`).
    local_mono_anchor: Option<(
        DateTime<Utc>,
        std::time::Instant,
        Option<std::time::Duration>,
    )>,

    /// Whether the current `control_time_anchor` was accepted under `local_trusted == true`,
    /// enabling one-time post-NTP reconciliation while capping trusted downward corrections.
    anchor_local_trusted: bool,

    /// Optional minimum `control_time` watermark (e.g., persisted from prior runs) below which
    /// `ControlTime` updates are rejected and `control_now` cannot fall (`[M-02]`, `[H-01]`, `[H-03]`).
    min_control_time_floor: Option<ControlTimeOrigin>,

    /// Static raw lower bound of persisted/configured `ControlTime` watermarks (never decremented
    /// by `MAX_BACKWARD_SKEW_SECS`, `[H-03]`).
    min_control_time_raw_floor: Option<DateTime<Utc>>,

    /// Cofactor-invariant 32-byte X25519 identifiers latched as wire-expired (`[H-02]`),
    /// collapsing all non-canonical encodings and 8-torsion variants `P + T_i`.
    wire_expired_keys: HashSet<[u8; 32]>,
    wire_expired_queued: HashSet<[u8; 32]>,
    wire_expired_order: VecDeque<[u8; 32]>,

    /// Broken (`bad01...`) representations matched strictly on non-wire (`!is_wire_node`)
    /// re-evaluations of already-sanitized peers (`[H-02]`).
    wire_expired_broken: HashSet<NodePublicKey>,
    wire_expired_broken_queued: HashSet<NodePublicKey>,
    wire_expired_broken_order: VecDeque<NodePublicKey>,

    /// Cofactor-invariant 32-byte X25519 identifiers latched as locally expired with their
    /// `(expired_at_expiry, canonical_key_bytes, latch_gen)`, surviving `StableId` rotation,
    /// key-bounce, torsion shifts, and `retain_peers` (`[H-02]`).
    local_expired_keys: HashMap<[u8; 32], LocalExpiredEntry>,
    local_expired_evict: BTreeSet<(u64, [u8; 32])>,
    next_latch_gen: u64,

    /// Cofactors previously accepted as live (non-expired), bounded LRU storing finalized
    /// dwell status (`dwelt: bool`) so absent 1-frame keys never age into Tier 2 (`post-d4ccb32`).
    previously_live_seq: HashMap<[u8; 32], (u64, bool)>,
    previously_live_lru: BTreeSet<(bool, u64, [u8; 32])>,
    next_live_seq: u64,
    /// Currently-live peers indexed by `StableId` and cofactor so untouched peers stay protected
    /// across delta churn (`RT1 M-2`). Each entry also keeps the canonical broken form of the
    /// live key so a broken wire-revoked key can be resolved back to its cofactor id before the
    /// active entry is discarded (`post-0758be6` Slice 1, RT1-2).
    active_live_peers: HashMap<StableId, ([u8; 32], NodePublicKey, std::time::Instant, u64, bool)>,
    active_live_lru: BTreeSet<(bool, u64, StableId)>,
    active_live_cofactors: HashMap<[u8; 32], (usize, std::time::Instant)>,
    /// Bounded 3-tier priority-LRU revoked cofactors surviving `retain_peers`/`remove_peer`:
    /// `0` = never-live, `1` = short-lived (`< LIVE_DWELL_PROTECT`), `2` = dwelt/extended.
    protected_expired_cofactors: HashMap<[u8; 32], (u8, u64)>,
    protected_expired_cofactors_lru: BTreeSet<(u8, u64, [u8; 32])>,
    /// Bounded 3-tier priority-LRU broken (`bad01...`) representations for wire-expired keys.
    protected_expired_broken: HashMap<NodePublicKey, (u8, u64)>,
    protected_expired_broken_lru: BTreeSet<(u8, u64, NodePublicKey)>,
    next_protected_seq: u64,

    /// Incremental O(1) pin reference counts for keys referenced by `previously_expired`.
    pinned_cofactor_counts: HashMap<[u8; 32], usize>,
    pinned_broken_counts: HashMap<NodePublicKey, usize>,

    /// FIFO index of non-`wire_expired` `previously_expired` entries for O(1) amortized eviction
    /// without ever evicting `wire_expired == true` entries (`post-35f8b10` Slice 1).
    non_wire_pristine_order: VecDeque<(StableId, u64)>,
    next_pristine_gen: u64,

    /// Highest accepted `ControlTime` observed by `on_control_time_at`, kept separate from
    /// `min_control_time_floor` so forward skew corrections still work (`[H-01]`).
    max_accepted_ct: Option<DateTime<Utc>>,

    /// Most recently accepted `(control_time, sample_local, sample_mono, sample_boot)` sample so
    /// forward NTP wall-clock jumps never double-count positive `clock_delta` while suspend still
    /// advances via boottime (`[H-03]`, `[M-07]`).
    last_accepted_sample: Option<ControlTimeSample>,

    /// Bounded memoized `ts_keys::x25519_cofactor_id` lookup table so repeated full-netmap
    /// reconnects and per-frame `reevaluate_expiry` passes avoid redundant Curve25519 scalar
    /// multiplications on already-seen node keys.
    key_cofactor_cache: HashMap<NodePublicKey, Option<[u8; 32]>>,
}

const MAX_PREVIOUSLY_EXPIRED_PEERS: usize = 32_768;
const MAX_LATCHED_EXPIRED_KEYS: usize = MAX_PREVIOUSLY_EXPIRED_PEERS * 3;
const LIVE_DWELL_PROTECT: std::time::Duration = std::time::Duration::from_secs(5);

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

    fn cached_cofactor_id(&mut self, key: NodePublicKey) -> Option<[u8; 32]> {
        const MAX_KEY_COFACTOR_CACHE: usize = MAX_PREVIOUSLY_EXPIRED_PEERS;
        if let Some(&cached) = self.key_cofactor_cache.get(&key) {
            return cached;
        }
        let cid = ts_keys::x25519_cofactor_id(&key.to_bytes());
        if self.key_cofactor_cache.len() >= MAX_KEY_COFACTOR_CACHE {
            self.key_cofactor_cache.clear();
        }
        self.key_cofactor_cache.insert(key, cid);
        cid
    }

    fn cached_cofactor_id_readonly(&self, key: NodePublicKey) -> Option<[u8; 32]> {
        if let Some(&cached) = self.key_cofactor_cache.get(&key) {
            return cached;
        }
        ts_keys::x25519_cofactor_id(&key.to_bytes())
    }

    fn inc_pin_fields(
        cofactors: &mut HashMap<[u8; 32], usize>,
        broken: &mut HashMap<NodePublicKey, usize>,
        cid: Option<[u8; 32]>,
        wire_expired: bool,
        node_key: NodePublicKey,
    ) {
        if let Some(cid) = cid {
            *cofactors.entry(cid).or_insert(0) += 1;
        }
        if wire_expired {
            *broken.entry(node_key).or_insert(0) += 1;
        }
    }

    fn dec_pin_fields(
        cofactors: &mut HashMap<[u8; 32], usize>,
        broken: &mut HashMap<NodePublicKey, usize>,
        cid: Option<[u8; 32]>,
        wire_expired: bool,
        node_key: NodePublicKey,
    ) {
        if let Some(cid) = cid
            && let Some(cnt) = cofactors.get_mut(&cid)
        {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                cofactors.remove(&cid);
            }
        }
        if wire_expired && let Some(cnt) = broken.get_mut(&node_key) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                broken.remove(&node_key);
            }
        }
    }

    fn reenqueue_cofactor_if_evictable(&mut self, cid: [u8; 32]) {
        if self.pinned_cofactor_counts.contains_key(&cid)
            || self.protected_expired_cofactors.contains_key(&cid)
        {
            return;
        }
        if self.wire_expired_keys.contains(&cid) && self.wire_expired_queued.insert(cid) {
            self.wire_expired_order.push_back(cid);
        }
        if let Some(&(_, _, lgen)) = self.local_expired_keys.get(&cid) {
            self.local_expired_evict.insert((lgen, cid));
        }
    }

    fn reenqueue_broken_if_evictable(&mut self, broken: NodePublicKey) {
        if self.pinned_broken_counts.contains_key(&broken)
            || self.protected_expired_broken.contains_key(&broken)
        {
            return;
        }
        if self.wire_expired_broken.contains(&broken)
            && self.wire_expired_broken_queued.insert(broken)
        {
            self.wire_expired_broken_order.push_back(broken);
        }
    }

    fn remove_local_expired_key(&mut self, cid: &[u8; 32]) {
        if let Some((_, _, lgen)) = self.local_expired_keys.remove(cid) {
            self.local_expired_evict.remove(&(lgen, *cid));
        }
    }

    fn remove_pristine(&mut self, id: &StableId) -> Option<PristinePeer> {
        let old = self.previously_expired.remove(id)?;
        Self::dec_pin_fields(
            &mut self.pinned_cofactor_counts,
            &mut self.pinned_broken_counts,
            old.key_cofactor_id,
            old.wire_expired,
            old.node_key,
        );
        if let Some(cid) = old.key_cofactor_id {
            self.reenqueue_cofactor_if_evictable(cid);
        }
        if old.wire_expired {
            self.reenqueue_broken_if_evictable(old.node_key);
        }
        Some(old)
    }

    fn push_non_wire_pristine_order(&mut self, id: StableId) -> u64 {
        if self.non_wire_pristine_order.len() >= MAX_PREVIOUSLY_EXPIRED_PEERS.saturating_mul(2) {
            let prev_map = &self.previously_expired;
            self.non_wire_pristine_order.retain(|(oid, ogen)| {
                matches!(prev_map.get(oid), Some(p) if !p.wire_expired && p.pristine_gen == *ogen)
            });
        }
        self.next_pristine_gen = self.next_pristine_gen.wrapping_add(1).max(1);
        let g = self.next_pristine_gen;
        self.non_wire_pristine_order.push_back((id, g));
        g
    }

    fn upsert_pristine(
        &mut self,
        id: StableId,
        update: impl FnOnce(&mut PristinePeer),
        insert: impl FnOnce() -> PristinePeer,
    ) {
        let prev_len = self.previously_expired.len();
        self.clear_active_live_peer(&id);
        match self.previously_expired.entry(id) {
            std::collections::btree_map::Entry::Occupied(mut occ) => {
                let id_key = occ.key().clone();
                let (old_cid, old_wire, old_nk) = {
                    let memo = occ.get_mut();
                    let old = (memo.key_cofactor_id, memo.wire_expired, memo.node_key);
                    Self::dec_pin_fields(
                        &mut self.pinned_cofactor_counts,
                        &mut self.pinned_broken_counts,
                        old.0,
                        old.1,
                        old.2,
                    );
                    update(memo);
                    let new_gen = !memo.wire_expired && (old.1 || memo.pristine_gen == 0);
                    if memo.wire_expired {
                        memo.pristine_gen = 0;
                    }
                    Self::inc_pin_fields(
                        &mut self.pinned_cofactor_counts,
                        &mut self.pinned_broken_counts,
                        memo.key_cofactor_id,
                        memo.wire_expired,
                        memo.node_key,
                    );
                    if new_gen {
                        let g = self.push_non_wire_pristine_order(id_key.clone());
                        if let Some(m) = self.previously_expired.get_mut(&id_key) {
                            m.pristine_gen = g;
                        }
                    }
                    old
                };
                if let Some(cid) = old_cid {
                    self.reenqueue_cofactor_if_evictable(cid);
                }
                if old_wire {
                    self.reenqueue_broken_if_evictable(old_nk);
                }
            }
            std::collections::btree_map::Entry::Vacant(vac) => {
                let key = vac.into_key();
                // Evaluate `insert()` unconditionally so `latch_local` and `first_transition`
                // still fire even if `previously_expired` is saturated with `wire_expired` peers.
                let mut memo = insert();
                if prev_len >= MAX_PREVIOUSLY_EXPIRED_PEERS {
                    // Pop oldest valid non-`wire_expired` entry in O(1) amortized time. Never
                    // evict `wire_expired == true` entries or fall back to `.keys().next()`
                    // (`post-35f8b10` Slice 1).
                    let mut evicted = false;
                    while let Some((vid, vgen)) = self.non_wire_pristine_order.pop_front() {
                        let valid = matches!(
                            self.previously_expired.get(&vid),
                            Some(p) if !p.wire_expired && p.pristine_gen == vgen
                        );
                        if valid {
                            self.remove_pristine(&vid);
                            evicted = true;
                            break;
                        }
                    }
                    if !evicted && self.previously_expired.len() >= MAX_PREVIOUSLY_EXPIRED_PEERS {
                        return;
                    }
                }
                if memo.wire_expired {
                    memo.pristine_gen = 0;
                } else {
                    memo.pristine_gen = self.push_non_wire_pristine_order(key.clone());
                }
                Self::inc_pin_fields(
                    &mut self.pinned_cofactor_counts,
                    &mut self.pinned_broken_counts,
                    memo.key_cofactor_id,
                    memo.wire_expired,
                    memo.node_key,
                );
                self.previously_expired.insert(key, memo);
            }
        }
    }

    fn note_active_live_peer(
        &mut self,
        id: &StableId,
        cid: [u8; 32],
        broken: NodePublicKey,
        mono_now: std::time::Instant,
    ) {
        self.next_live_seq = self.next_live_seq.wrapping_add(1).max(1);
        let seq = self.next_live_seq;
        let now = std::time::Instant::now();
        let dwelt = now.saturating_duration_since(mono_now) >= LIVE_DWELL_PROTECT;
        if let Some(&(old_cid, old_broken, old_first, old_seq, old_dwelt)) =
            self.active_live_peers.get(id)
        {
            if old_cid == cid {
                let first = old_first.min(mono_now);
                let eff_dwelt = old_dwelt
                    || dwelt
                    || now.saturating_duration_since(first) >= LIVE_DWELL_PROTECT;
                self.active_live_lru
                    .remove(&(old_dwelt, old_seq, id.clone()));
                self.active_live_lru.insert((eff_dwelt, seq, id.clone()));
                self.active_live_peers
                    .insert(id.clone(), (cid, old_broken, first, seq, eff_dwelt));
                if let Some((_, cf_first)) = self.active_live_cofactors.get_mut(&cid) {
                    *cf_first = (*cf_first).min(first);
                }
                return;
            }
            self.clear_active_live_peer(id);
        }
        self.active_live_peers
            .insert(id.clone(), (cid, broken, mono_now, seq, dwelt));
        self.active_live_lru.insert((dwelt, seq, id.clone()));
        self.active_live_cofactors
            .entry(cid)
            .and_modify(|(cnt, first)| {
                *cnt += 1;
                *first = (*first).min(mono_now);
            })
            .or_insert((1, mono_now));
        while self.active_live_peers.len() > MAX_PREVIOUSLY_EXPIRED_PEERS {
            let Some((flag, oldest_seq, oldest_id)) = self.active_live_lru.pop_first() else {
                break;
            };
            if !flag
                && let Some(&(_, _, first_seen, _, _)) = self.active_live_peers.get(&oldest_id)
                && std::time::Instant::now().saturating_duration_since(first_seen)
                    >= LIVE_DWELL_PROTECT
            {
                // Promote the dwelt entry in place rather than evicting a resident active node
                // for a transient one.
                if let Some(entry) = self.active_live_peers.get_mut(&oldest_id) {
                    entry.4 = true;
                }
                self.active_live_lru.insert((true, oldest_seq, oldest_id));
                continue;
            }
            self.clear_active_live_peer(&oldest_id);
        }
    }

    fn clear_active_live_peer(&mut self, id: &StableId) {
        let Some((cid, _broken, first_seen, seq, dwelt)) = self.active_live_peers.remove(id) else {
            return;
        };
        self.active_live_lru.remove(&(dwelt, seq, id.clone()));
        if let Some((cnt, _)) = self.active_live_cofactors.get_mut(&cid) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.active_live_cofactors.remove(&cid);
            }
        }
        let dwelt =
            std::time::Instant::now().saturating_duration_since(first_seen) >= LIVE_DWELL_PROTECT;
        if dwelt {
            self.record_previously_live(cid, true);
        }
    }

    fn record_previously_live(&mut self, cid: [u8; 32], dwelt: bool) {
        self.next_live_seq = self.next_live_seq.wrapping_add(1).max(1);
        let seq = self.next_live_seq;
        let eff_dwelt = if let Some((old_seq, old_dwelt)) = self.previously_live_seq.remove(&cid) {
            self.previously_live_lru.remove(&(old_dwelt, old_seq, cid));
            old_dwelt || dwelt
        } else {
            dwelt
        };
        if self.previously_live_lru.len() >= MAX_PREVIOUSLY_EXPIRED_PEERS {
            let oldest_is_dwelt = self
                .previously_live_lru
                .first()
                .is_none_or(|&(ev_dwelt, _, _)| ev_dwelt);
            if !eff_dwelt && oldest_is_dwelt {
                // Never evict a dwelt entry for a transient one.
                return;
            }
            if let Some((ev_dwelt, ev_seq, ev_cid)) = self.previously_live_lru.pop_first()
                && self.previously_live_seq.get(&ev_cid) == Some(&(ev_seq, ev_dwelt))
            {
                self.previously_live_seq.remove(&ev_cid);
            }
        }
        self.previously_live_seq.insert(cid, (seq, eff_dwelt));
        self.previously_live_lru.insert((eff_dwelt, seq, cid));
        while self.previously_live_seq.len() > MAX_PREVIOUSLY_EXPIRED_PEERS {
            let Some((ev_dwelt, ev_seq, ev_cid)) = self.previously_live_lru.pop_first() else {
                break;
            };
            if self.previously_live_seq.get(&ev_cid) == Some(&(ev_seq, ev_dwelt)) {
                self.previously_live_seq.remove(&ev_cid);
            }
        }
    }

    fn live_tier_for(&self, cid: &[u8; 32], mono_now: std::time::Instant) -> u8 {
        if let Some(&(_, active_first)) = self.active_live_cofactors.get(cid)
            && mono_now.saturating_duration_since(active_first) >= LIVE_DWELL_PROTECT
        {
            return 2;
        }
        if let Some(&(_, dwelt)) = self.previously_live_seq.get(cid) {
            return if dwelt { 2 } else { 1 };
        }
        if self.active_live_cofactors.contains_key(cid) {
            1
        } else {
            0
        }
    }

    fn remove_protected_cofactor(&mut self, cid: &[u8; 32]) {
        if let Some((tier, seq)) = self.protected_expired_cofactors.remove(cid) {
            self.protected_expired_cofactors_lru
                .remove(&(tier, seq, *cid));
            self.reenqueue_cofactor_if_evictable(*cid);
        }
    }

    fn protect_expired_cofactor_with_min_tier(&mut self, cid: [u8; 32], min_tier: u8) -> u8 {
        let tier = min_tier.max(self.live_tier_for(&cid, std::time::Instant::now()));
        self.next_protected_seq = self.next_protected_seq.wrapping_add(1).max(1);
        let seq = self.next_protected_seq;
        if let Some(&(old_tier, old_seq)) = self.protected_expired_cofactors.get(&cid) {
            let eff_tier = old_tier.max(tier);
            self.protected_expired_cofactors_lru
                .remove(&(old_tier, old_seq, cid));
            self.protected_expired_cofactors
                .insert(cid, (eff_tier, seq));
            self.protected_expired_cofactors_lru
                .insert((eff_tier, seq, cid));
            return eff_tier;
        }
        if self.protected_expired_cofactors.len() >= MAX_PREVIOUSLY_EXPIRED_PEERS {
            let Some(&(ev_tier, ev_seq, ev_cid)) = self.protected_expired_cofactors_lru.first()
            else {
                return tier;
            };
            if tier < ev_tier {
                return tier;
            }
            self.protected_expired_cofactors_lru
                .remove(&(ev_tier, ev_seq, ev_cid));
            self.protected_expired_cofactors.remove(&ev_cid);
            self.reenqueue_cofactor_if_evictable(ev_cid);
        }
        self.protected_expired_cofactors.insert(cid, (tier, seq));
        self.protected_expired_cofactors_lru
            .insert((tier, seq, cid));
        tier
    }

    fn protect_expired_cofactor(&mut self, cid: [u8; 32]) -> u8 {
        self.protect_expired_cofactor_with_min_tier(cid, 0)
    }

    fn protect_expired_broken(&mut self, broken: NodePublicKey, tier: u8) {
        self.next_protected_seq = self.next_protected_seq.wrapping_add(1).max(1);
        let seq = self.next_protected_seq;
        if let Some(&(old_tier, old_seq)) = self.protected_expired_broken.get(&broken) {
            let eff_tier = old_tier.max(tier);
            self.protected_expired_broken_lru
                .remove(&(old_tier, old_seq, broken));
            self.protected_expired_broken
                .insert(broken, (eff_tier, seq));
            self.protected_expired_broken_lru
                .insert((eff_tier, seq, broken));
            return;
        }
        if self.protected_expired_broken.len() >= MAX_PREVIOUSLY_EXPIRED_PEERS {
            let Some(&(ev_tier, ev_seq, ev_broken)) = self.protected_expired_broken_lru.first()
            else {
                return;
            };
            if tier < ev_tier {
                return;
            }
            self.protected_expired_broken_lru
                .remove(&(ev_tier, ev_seq, ev_broken));
            self.protected_expired_broken.remove(&ev_broken);
            self.reenqueue_broken_if_evictable(ev_broken);
        }
        self.protected_expired_broken.insert(broken, (tier, seq));
        self.protected_expired_broken_lru
            .insert((tier, seq, broken));
    }

    fn latch_wire_expired_broken(&mut self, broken: NodePublicKey, tier: u8) {
        self.protect_expired_broken(broken, tier);
        if self.wire_expired_broken.insert(broken) {
            if self.wire_expired_broken_queued.insert(broken) {
                self.wire_expired_broken_order.push_back(broken);
            }
            while self.wire_expired_broken.len() > MAX_LATCHED_EXPIRED_KEYS {
                let Some(cand) = self.wire_expired_broken_order.pop_front() else {
                    break;
                };
                self.wire_expired_broken_queued.remove(&cand);
                if !self.wire_expired_broken.contains(&cand)
                    || self.pinned_broken_counts.contains_key(&cand)
                    || self.protected_expired_broken.contains_key(&cand)
                {
                    continue;
                }
                self.wire_expired_broken.remove(&cand);
            }
        }
    }

    fn latch_wire_expired_key(&mut self, cid: [u8; 32], broken: NodePublicKey) {
        let eff_tier = self.protect_expired_cofactor(cid);
        self.latch_wire_expired_broken(broken, eff_tier);
        if self.wire_expired_keys.insert(cid) {
            if self.wire_expired_queued.insert(cid) {
                self.wire_expired_order.push_back(cid);
            }
            while self.wire_expired_keys.len() > MAX_LATCHED_EXPIRED_KEYS {
                let Some(cand) = self.wire_expired_order.pop_front() else {
                    break;
                };
                self.wire_expired_queued.remove(&cand);
                if !self.wire_expired_keys.contains(&cand)
                    || self.pinned_cofactor_counts.contains_key(&cand)
                    || self.protected_expired_cofactors.contains_key(&cand)
                {
                    continue;
                }
                self.wire_expired_keys.remove(&cand);
            }
        }
    }

    /// Latch a wire-revoked key: prefer the cofactor id (canonical, rotation-proof, clears any
    /// competing local latch so the wire verdict wins), falling back to the broken representation
    /// alone when no cofactor can be resolved (`post-0758be6` Slice 1).
    fn latch_wire_expired(&mut self, cid: Option<[u8; 32]>, broken: NodePublicKey) {
        match cid {
            Some(cid) => {
                self.latch_wire_expired_key(cid, broken);
                self.remove_local_expired_key(&cid);
            }
            None => self.latch_wire_expired_broken(broken, 0),
        }
    }

    fn latch_local_expired_key(
        &mut self,
        cid: [u8; 32],
        canon: [u8; 32],
        expiry: Option<DateTime<Utc>>,
        min_tier: u8,
    ) {
        self.protect_expired_cofactor_with_min_tier(cid, min_tier);
        self.next_latch_gen = self.next_latch_gen.wrapping_add(1);
        let latch_gen = self.next_latch_gen;
        if let Some(occ) = self.local_expired_keys.get_mut(&cid) {
            self.local_expired_evict.remove(&(occ.2, cid));
            let merged = match (occ.0, expiry) {
                (Some(old_exp), Some(new_exp)) => Some(old_exp.max(new_exp)),
                (old_exp, new_exp) => old_exp.or(new_exp),
            };
            *occ = (merged, occ.1, latch_gen);
            if !self.pinned_cofactor_counts.contains_key(&cid)
                && !self.protected_expired_cofactors.contains_key(&cid)
            {
                self.local_expired_evict.insert((latch_gen, cid));
            }
        } else {
            while self.local_expired_keys.len() >= MAX_LATCHED_EXPIRED_KEYS {
                let Some((_, cand)) = self.local_expired_evict.pop_first() else {
                    break;
                };
                if !self.local_expired_keys.contains_key(&cand)
                    || self.pinned_cofactor_counts.contains_key(&cand)
                    || self.protected_expired_cofactors.contains_key(&cand)
                {
                    continue;
                }
                self.local_expired_keys.remove(&cand);
            }
            self.local_expired_keys
                .insert(cid, (expiry, canon, latch_gen));
            if !self.pinned_cofactor_counts.contains_key(&cid)
                && !self.protected_expired_cofactors.contains_key(&cid)
            {
                self.local_expired_evict.insert((latch_gen, cid));
            }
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

    fn effective_local_now_with_boottime(
        &self,
        local_now: DateTime<Utc>,
        mono_now: std::time::Instant,
        boot_now: Option<std::time::Duration>,
    ) -> DateTime<Utc> {
        let Some((anchor_local, anchor_mono, anchor_boot)) = self.local_mono_anchor else {
            return local_now;
        };
        let elapsed_secs =
            elapsed_with_boottime(mono_now, anchor_mono, boot_now, anchor_boot).as_secs();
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
        let eff_local = self.effective_local_now_with_boottime(local_now, mono_now, boot_now);
        let epoch_plus_year = flag_expired_peers_epoch() + TimeDelta::days(365);
        let local_trusted = eff_local >= epoch_plus_year
            && self
                .min_control_time_raw_floor
                .is_none_or(|f| eff_local + TimeDelta::days(30) >= f);
        if local_trusted {
            let trusted_upper = self
                .min_control_time_raw_floor
                .map_or(eff_local, |f| eff_local.max(f))
                + TimeDelta::days(30);
            if control_time > trusted_upper {
                tracing::warn!(
                    %control_time,
                    %eff_local,
                    %trusted_upper,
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
            if let Some(f) = self.min_control_time_raw_floor
                && control_time > f + TimeDelta::days(365)
            {
                tracing::warn!(
                    %control_time,
                    floor = %f,
                    "ignoring excessive jump beyond persisted watermark floor"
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
                let post_ntp_recovery = local_trusted && !self.anchor_local_trusted;
                if !post_ntp_recovery {
                    let expected_local_min = prev_local
                        .checked_add_signed(elapsed)
                        .unwrap_or(DateTime::<Utc>::MAX_UTC)
                        .checked_sub_signed(max_backward)
                        .unwrap_or(flag_expired_peers_epoch());
                    let max_trusted_downward = TimeDelta::hours(4);
                    if prev_local < epoch_plus_year
                        || self.clock_delta <= TimeDelta::seconds(MIN_CLOCK_DELTA_SECS)
                        || eff_local < expected_local_min
                        || expected_now - control_time > max_trusted_downward
                    {
                        tracing::warn!(
                            %control_time,
                            %expected_min,
                            "ignoring backward local-correction MapResponse.ControlTime"
                        );
                        return self.clock_delta;
                    }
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
            self.anchor_local_trusted = local_trusted;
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
            let prev_mono_local = self.local_mono_anchor.map(|(al, am, ab)| {
                let elapsed_secs = elapsed_with_boottime(mono_now, am, boot_now, ab).as_secs();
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
                self.local_mono_anchor = Some((anchor_local, mono_now, boot_now));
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
        let mut removed = Vec::new();
        let mut checked_kept = HashSet::new();
        self.previously_expired.retain(|id, memo| {
            let kept = keep(id);
            if kept {
                checked_kept.insert(id.clone());
            } else {
                removed.push((memo.key_cofactor_id, memo.wire_expired, memo.node_key));
            }
            kept
        });
        let stale_active: Vec<StableId> = self
            .active_live_peers
            .keys()
            .filter(|id| !checked_kept.contains(*id) && !keep(id))
            .cloned()
            .collect();
        for id in stale_active {
            self.clear_active_live_peer(&id);
        }
        for (cid, wire_expired, node_key) in removed {
            Self::dec_pin_fields(
                &mut self.pinned_cofactor_counts,
                &mut self.pinned_broken_counts,
                cid,
                wire_expired,
                node_key,
            );
            if let Some(c) = cid {
                self.reenqueue_cofactor_if_evictable(c);
            }
            if wire_expired {
                self.reenqueue_broken_if_evictable(node_key);
            }
        }
        let prev_map = &self.previously_expired;
        self.non_wire_pristine_order.retain(|(oid, ogen)| {
            matches!(prev_map.get(oid), Some(p) if !p.wire_expired && p.pristine_gen == *ogen)
        });
    }

    /// Drop any memoized `previously_expired` entry for `id` (e.g. when evicting a peer from the
    /// tracked table) and decrement its pin refcounts without clearing key latches.
    pub fn remove_peer(&mut self, id: &StableId) {
        self.clear_active_live_peer(id);
        drop(self.remove_pristine(id));
    }

    /// Read-only check returning whether `peer` is currently expired according to wire state,
    /// latched wire/local keys, `previously_expired`, or `node_key_expiry <= control_now`.
    #[must_use]
    pub fn is_effectively_expired(&self, peer: &Node, now: DateTime<Utc>) -> bool {
        self.is_effectively_expired_with_control_now(peer, self.usable_control_now(now))
    }

    /// Variant of [`Self::is_effectively_expired`] taking a precomputed [`Self::usable_control_now`]
    /// so large peer batches do not query monotonic clocks once per peer.
    #[must_use]
    pub fn is_effectively_expired_with_control_now(
        &self,
        peer: &Node,
        control_now: Option<DateTime<Utc>>,
    ) -> bool {
        if peer.expired {
            return true;
        }
        let peer_bytes = peer.node_key.to_bytes();
        let is_already_broken = peer_bytes.starts_with(&ts_keys::BAD_OLD_PREFIX);
        if is_already_broken && self.wire_expired_broken.contains(&peer.node_key) {
            return true;
        }
        let has_pristine = self.previously_expired.contains_key(&peer.stable_id);
        let need_cofactor = !is_already_broken
            && (!self.wire_expired_keys.is_empty()
                || !self.local_expired_keys.is_empty()
                || has_pristine);
        let peer_cofactor_id = need_cofactor
            .then(|| self.cached_cofactor_id_readonly(peer.node_key))
            .flatten();
        if peer_cofactor_id.is_some_and(|cid| self.wire_expired_keys.contains(&cid)) {
            return true;
        }
        if !has_pristine && self.local_expired_keys.is_empty() {
            return control_now.is_some_and(|cn| peer.node_key_expiry.is_some_and(|e| e <= cn));
        }
        let peer_key_is_canonical = ts_keys::is_canonical_x25519_public(&peer_bytes);
        let peer_canon = canonical_bytes(peer.node_key);
        let Some(control_now) = control_now else {
            if let Some(pristine) = self.previously_expired.get(&peer.stable_id) {
                let same_key = Self::same_pristine_key(
                    true,
                    peer.node_key,
                    peer_canon,
                    peer_cofactor_id,
                    pristine,
                );
                if same_key || peer_cofactor_id.is_none() {
                    return true;
                }
            }
            if peer_cofactor_id.is_some_and(|cid| self.local_expired_keys.contains_key(&cid)) {
                return true;
            }
            return peer.expired;
        };
        if let Some(pristine) = self.previously_expired.get(&peer.stable_id) {
            let same_key = Self::same_pristine_key(
                true,
                peer.node_key,
                peer_canon,
                peer_cofactor_id,
                pristine,
            );
            if same_key || peer_cofactor_id.is_none() {
                let pristine_canon = canonical_bytes(pristine.node_key);
                let extended = !pristine.wire_expired
                    && peer_key_is_canonical
                    && peer_canon == pristine_canon
                    && same_key
                    && !peer.expired
                    && match (peer.node_key_expiry, pristine.expired_at_expiry) {
                        (Some(exp), Some(old_exp)) => exp > old_exp && exp > control_now,
                        (Some(exp), None) => exp > control_now,
                        (None, _) => false,
                    };
                return !extended;
            }
        }
        if let Some(cid) = peer_cofactor_id
            && let Some(&(latched_exp, latched_canon, _)) = self.local_expired_keys.get(&cid)
        {
            let extended = !peer.expired
                && peer_key_is_canonical
                && peer_canon == latched_canon
                && match (peer.node_key_expiry, latched_exp) {
                    (Some(exp), Some(old_exp)) => exp > old_exp && exp > control_now,
                    (Some(exp), None) => exp > control_now,
                    (None, _) => false,
                };
            return !extended;
        }
        peer.expired
            || peer
                .node_key_expiry
                .is_some_and(|expiry| expiry <= control_now)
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
        let eff_local = self.effective_local_now_with_boottime(local_now, mono_now, boot_now);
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
    pub fn usable_control_now(&self, local_now: DateTime<Utc>) -> Option<DateTime<Utc>> {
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

    fn same_pristine_key(
        is_wire_node: bool,
        peer_node_key: NodePublicKey,
        peer_canon: [u8; 32],
        peer_cofactor_id: Option<[u8; 32]>,
        memo: &PristinePeer,
    ) -> bool {
        let broken_memo = canonical_broken(memo.node_key);
        if !is_wire_node && peer_node_key == broken_memo {
            return true;
        }
        // A wire-expired memo without a cofactor id only records the canonical broken key;
        // match the peer against that broken form so an un-expiry of the original key cannot
        // clear the memo (`post-0758be6` Slice 1, audit RT1-2).
        if is_wire_node
            && memo.wire_expired
            && memo.key_cofactor_id.is_none()
            && broken_memo == canonical_broken(peer_node_key)
        {
            return true;
        }
        match (peer_cofactor_id, memo.key_cofactor_id) {
            (Some(a), Some(b)) => a == b,
            _ => peer_canon == canonical_bytes(memo.node_key),
        }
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
        let peer_cofactor_id = (!is_already_broken)
            .then(|| self.cached_cofactor_id(peer.node_key))
            .flatten();
        let peer_canon_contributory = peer_cofactor_id.is_some();
        let stored_peer_key = if peer_canon_contributory {
            NodePublicKey::from(peer_canon)
        } else {
            peer.node_key
        };
        let broken_peer = canonical_broken(peer.node_key);
        // Resolve the wire-revoked cofactor id from the peer's own key, its last-known active
        // live key (canonical broken form match), or the memoized pristine entry, then latch the
        // canonical broken key so a later un-expiry of the same key can never revive it — even
        // under `StableId` rotation or when the wire key is already broken (`post-0758be6` Slice 1,
        // audit Dual-1B/RT1-1/RT1-2).
        let wire_latch_cid = if is_wire_node && peer.expired {
            let resolved = peer_cofactor_id
                .or_else(|| {
                    self.active_live_peers.get(&peer.stable_id).and_then(
                        |&(cid, active_broken, ..)| (active_broken == broken_peer).then_some(cid),
                    )
                })
                .or_else(|| {
                    self.previously_expired
                        .get(&peer.stable_id)
                        .and_then(|memo| memo.key_cofactor_id)
                });
            self.latch_wire_expired(resolved, broken_peer);
            resolved
        } else {
            None
        };
        let key_wire_latched = (is_already_broken
            && self.wire_expired_broken.contains(&peer.node_key))
            || peer_cofactor_id.is_some_and(|cid| self.wire_expired_keys.contains(&cid));
        let usable_now = self.usable_control_now(local_now);
        let Some(control_now) = usable_now else {
            if key_wire_latched {
                let is_sanitized_input = peer.expired
                    && peer.underlay_addresses.is_empty()
                    && peer.derp_region.is_none()
                    && peer.node_key == broken_peer;
                self.upsert_pristine(
                    peer.stable_id.clone(),
                    |memo| {
                        memo.wire_expired = true;
                        memo.underlay_addresses.clear();
                        memo.derp_region = None;
                        memo.node_key = broken_peer;
                        if is_wire_node && let Some(cid) = wire_latch_cid.or(peer_cofactor_id) {
                            memo.key_cofactor_id = Some(cid);
                        }
                    },
                    || PristinePeer {
                        node_key: broken_peer,
                        underlay_addresses: Vec::new(),
                        derp_region: None,
                        expired_at_expiry: peer.node_key_expiry,
                        wire_expired: true,
                        key_cofactor_id: wire_latch_cid.or(peer_cofactor_id),
                        pristine_gen: 0,
                    },
                );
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
                    let same_key = Self::same_pristine_key(
                        is_wire_node,
                        peer.node_key,
                        peer_canon,
                        peer_cofactor_id,
                        pristine,
                    );
                    if !same_key && peer_canon_contributory {
                        self.remove_pristine(&peer.stable_id);
                    } else {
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
                if let Some(cid) = peer_cofactor_id
                    && let Some(&(latched_exp, latched_canon, _)) =
                        self.local_expired_keys.get(&cid)
                {
                    if !self.previously_expired.contains_key(&peer.stable_id) {
                        self.upsert_pristine(
                            peer.stable_id.clone(),
                            |_| {},
                            || PristinePeer {
                                node_key: NodePublicKey::from(latched_canon),
                                underlay_addresses: Vec::new(),
                                derp_region: None,
                                expired_at_expiry: latched_exp,
                                wire_expired: false,
                                key_cofactor_id: Some(cid),
                                pristine_gen: 0,
                            },
                        );
                    }
                    let mut sanitized = peer.clone();
                    sanitized.expired = true;
                    sanitized.underlay_addresses.clear();
                    sanitized.derp_region = None;
                    sanitized.node_key = canonical_broken(NodePublicKey::from(latched_canon));
                    return Some(FlaggedPeer {
                        peer: sanitized,
                        first_transition: false,
                    });
                }
                if is_wire_node && let Some(cid) = peer_cofactor_id {
                    let mono_now = std::time::Instant::now();
                    self.record_previously_live(cid, false);
                    self.note_active_live_peer(&peer.stable_id, cid, broken_peer, mono_now);
                }
                return None;
            }
            let is_sanitized_input = peer.underlay_addresses.is_empty()
                && peer.derp_region.is_none()
                && peer.node_key == broken_peer;
            self.upsert_pristine(
                peer.stable_id.clone(),
                |memo| {
                    let same_key = Self::same_pristine_key(
                        is_wire_node,
                        peer.node_key,
                        peer_canon,
                        peer_cofactor_id,
                        memo,
                    );
                    if !same_key && peer_canon_contributory {
                        memo.node_key = if is_wire_node {
                            broken_peer
                        } else {
                            stored_peer_key
                        };
                        memo.underlay_addresses.clear();
                        memo.derp_region = None;
                        memo.wire_expired = is_wire_node;
                        memo.key_cofactor_id = peer_cofactor_id;
                    } else if is_wire_node {
                        memo.wire_expired = true;
                        if let Some(cid) = wire_latch_cid.or(peer_cofactor_id) {
                            memo.key_cofactor_id = Some(cid);
                        }
                    }
                    if is_wire_node {
                        // Wire-expired memos always pin the canonical broken key so pin
                        // accounting matches `wire_expired_broken` (`post-0758be6` Slice 1).
                        memo.node_key = broken_peer;
                        memo.underlay_addresses.clear();
                        memo.derp_region = None;
                    }
                },
                || PristinePeer {
                    node_key: if is_wire_node {
                        broken_peer
                    } else {
                        stored_peer_key
                    },
                    underlay_addresses: Vec::new(),
                    derp_region: None,
                    expired_at_expiry: peer.node_key_expiry,
                    wire_expired: is_wire_node,
                    key_cofactor_id: if is_wire_node {
                        wire_latch_cid.or(peer_cofactor_id)
                    } else {
                        peer_cofactor_id
                    },
                    pristine_gen: 0,
                },
            );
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

        // Never treat a cofactor key latched as wire-expired as live or extendable even if
        // `StableId` rotated, a torsion variant was substituted, or `node_key_expiry` is
        // `None`/future (`[H-02]`).
        if key_wire_latched {
            let is_sanitized_input = peer.expired
                && peer.underlay_addresses.is_empty()
                && peer.derp_region.is_none()
                && peer.node_key == broken_peer;
            self.upsert_pristine(
                peer.stable_id.clone(),
                |memo| {
                    memo.wire_expired = true;
                    memo.underlay_addresses.clear();
                    memo.derp_region = None;
                    memo.node_key = broken_peer;
                    if is_wire_node && let Some(cid) = wire_latch_cid.or(peer_cofactor_id) {
                        memo.key_cofactor_id = Some(cid);
                    }
                    memo.expired_at_expiry = match (memo.expired_at_expiry, peer.node_key_expiry) {
                        (Some(old_exp), Some(new_exp)) => Some(old_exp.max(new_exp)),
                        (old_exp, new_exp) => old_exp.or(new_exp).or(Some(control_now)),
                    };
                },
                || PristinePeer {
                    node_key: broken_peer,
                    underlay_addresses: Vec::new(),
                    derp_region: None,
                    expired_at_expiry: peer.node_key_expiry.or(Some(control_now)),
                    wire_expired: true,
                    key_cofactor_id: wire_latch_cid.or(peer_cofactor_id),
                    pristine_gen: 0,
                },
            );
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
                let pristine_cid = pristine.key_cofactor_id;
                let same_key = Self::same_pristine_key(
                    is_wire_node,
                    peer.node_key,
                    peer_canon,
                    peer_cofactor_id,
                    pristine,
                );
                if !same_key && peer_canon_contributory {
                    self.remove_pristine(&peer.stable_id);
                } else {
                    let key_ok = (peer_key_is_canonical && peer_canon == pristine_canon)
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
                        if let Some(cid) = pristine_cid {
                            let was_dwelt = self
                                .protected_expired_cofactors
                                .get(&cid)
                                .is_some_and(|&(t, _)| t >= 2)
                                || self.previously_live_seq.get(&cid).is_some_and(|&(_, d)| d);
                            self.remove_local_expired_key(&cid);
                            self.remove_protected_cofactor(&cid);
                            let mono_now = std::time::Instant::now();
                            self.record_previously_live(cid, was_dwelt);
                            let active_mono = if was_dwelt {
                                mono_now.checked_sub(LIVE_DWELL_PROTECT).unwrap_or(mono_now)
                            } else {
                                mono_now
                            };
                            self.note_active_live_peer(
                                &peer.stable_id,
                                cid,
                                broken_peer,
                                active_mono,
                            );
                        }
                        let pristine = self
                            .remove_pristine(&peer.stable_id)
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
                    if is_wire_node && peer.expired {
                        self.upsert_pristine(
                            peer.stable_id.clone(),
                            |memo| {
                                memo.wire_expired = true;
                                memo.node_key = broken_peer;
                                memo.underlay_addresses.clear();
                                memo.derp_region = None;
                                if let Some(cid) =
                                    wire_latch_cid.or(pristine_cid).or(peer_cofactor_id)
                                {
                                    memo.key_cofactor_id = Some(cid);
                                }
                                memo.expired_at_expiry =
                                    match (memo.expired_at_expiry, peer.node_key_expiry) {
                                        (Some(old_exp), Some(new_exp)) => {
                                            Some(old_exp.max(new_exp))
                                        }
                                        (old_exp, new_exp) => {
                                            old_exp.or(new_exp).or(Some(control_now))
                                        }
                                    };
                            },
                            || PristinePeer {
                                node_key: broken_peer,
                                underlay_addresses: Vec::new(),
                                derp_region: None,
                                expired_at_expiry: peer.node_key_expiry.or(Some(control_now)),
                                wire_expired: true,
                                key_cofactor_id: wire_latch_cid.or(peer_cofactor_id),
                                pristine_gen: 0,
                            },
                        );
                        if let Some(cid) = wire_latch_cid.or(pristine_cid).or(peer_cofactor_id) {
                            self.latch_wire_expired_key(cid, broken_pristine);
                            self.remove_local_expired_key(&cid);
                        }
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
            if let Some(cid) = peer_cofactor_id
                && let Some(&(latched_exp, latched_canon, _)) = self.local_expired_keys.get(&cid)
            {
                let extended = !peer.expired
                    && peer_key_is_canonical
                    && peer_canon == latched_canon
                    && match (peer.node_key_expiry, latched_exp) {
                        (Some(exp), Some(old_exp)) => exp > old_exp && exp > control_now,
                        (Some(exp), None) => exp > control_now,
                        (None, _) => false,
                    };
                if extended {
                    let was_dwelt = self
                        .protected_expired_cofactors
                        .get(&cid)
                        .is_some_and(|&(t, _)| t >= 2)
                        || self.previously_live_seq.get(&cid).is_some_and(|&(_, d)| d);
                    self.remove_local_expired_key(&cid);
                    self.remove_protected_cofactor(&cid);
                    let mono_now = std::time::Instant::now();
                    self.record_previously_live(cid, was_dwelt);
                    let active_mono = if was_dwelt {
                        mono_now.checked_sub(LIVE_DWELL_PROTECT).unwrap_or(mono_now)
                    } else {
                        mono_now
                    };
                    self.note_active_live_peer(&peer.stable_id, cid, broken_peer, active_mono);
                } else {
                    if !self.previously_expired.contains_key(&peer.stable_id) {
                        self.upsert_pristine(
                            peer.stable_id.clone(),
                            |_| {},
                            || PristinePeer {
                                node_key: NodePublicKey::from(latched_canon),
                                underlay_addresses: Vec::new(),
                                derp_region: None,
                                expired_at_expiry: latched_exp,
                                wire_expired: false,
                                key_cofactor_id: Some(cid),
                                pristine_gen: 0,
                            },
                        );
                    }
                    let broken_latched = canonical_broken(NodePublicKey::from(latched_canon));
                    if peer.expired
                        && peer.underlay_addresses.is_empty()
                        && peer.derp_region.is_none()
                        && peer.node_key == broken_latched
                    {
                        return None;
                    }
                    let mut sanitized = peer.clone();
                    sanitized.expired = true;
                    sanitized.underlay_addresses.clear();
                    sanitized.derp_region = None;
                    sanitized.node_key = broken_latched;
                    return Some(FlaggedPeer {
                        peer: sanitized,
                        first_transition: false,
                    });
                }
            }
            if !peer.expired {
                if let Some(cid) = peer_cofactor_id {
                    let mono_now = std::time::Instant::now();
                    self.record_previously_live(cid, false);
                    self.note_active_live_peer(&peer.stable_id, cid, broken_peer, mono_now);
                }
                return None;
            }
        }

        if peer.expired {
            let is_sanitized_input = peer.underlay_addresses.is_empty()
                && peer.derp_region.is_none()
                && peer.node_key == broken_peer;
            self.upsert_pristine(
                peer.stable_id.clone(),
                |memo| {
                    let same_key = Self::same_pristine_key(
                        is_wire_node,
                        peer.node_key,
                        peer_canon,
                        peer_cofactor_id,
                        memo,
                    );
                    if !same_key && peer_canon_contributory {
                        memo.node_key = if is_wire_node {
                            broken_peer
                        } else {
                            stored_peer_key
                        };
                        memo.underlay_addresses.clear();
                        memo.derp_region = None;
                        memo.wire_expired = is_wire_node;
                        memo.key_cofactor_id = peer_cofactor_id;
                    } else if is_wire_node {
                        memo.wire_expired = true;
                        if let Some(cid) = wire_latch_cid.or(peer_cofactor_id) {
                            memo.key_cofactor_id = Some(cid);
                        }
                    }
                    if is_wire_node {
                        // Wire-expired memos always pin the canonical broken key so pin
                        // accounting matches `wire_expired_broken` (`post-0758be6` Slice 1).
                        memo.node_key = broken_peer;
                        memo.underlay_addresses.clear();
                        memo.derp_region = None;
                    }
                    if memo.wire_expired {
                        memo.expired_at_expiry =
                            match (memo.expired_at_expiry, peer.node_key_expiry) {
                                (Some(old_exp), Some(new_exp)) => Some(old_exp.max(new_exp)),
                                (old_exp, new_exp) => old_exp.or(new_exp).or(Some(control_now)),
                            };
                    }
                },
                || PristinePeer {
                    node_key: if is_wire_node {
                        broken_peer
                    } else {
                        stored_peer_key
                    },
                    underlay_addresses: Vec::new(),
                    derp_region: None,
                    expired_at_expiry: peer.node_key_expiry.or(Some(control_now)),
                    wire_expired: is_wire_node,
                    key_cofactor_id: if is_wire_node {
                        wire_latch_cid.or(peer_cofactor_id)
                    } else {
                        peer_cofactor_id
                    },
                    pristine_gen: 0,
                },
            );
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

        let key_locally_latched =
            peer_cofactor_id.is_some_and(|cid| self.local_expired_keys.contains_key(&cid));
        let was_known_expired =
            self.previously_expired.contains_key(&peer.stable_id) || key_locally_latched;
        let first_transition = core::cell::Cell::new(false);
        let broken_out = core::cell::Cell::new(broken_peer);
        let latch_local = core::cell::Cell::new(None);
        let prior_tier = peer_cofactor_id
            .map(|cid| self.live_tier_for(&cid, std::time::Instant::now()))
            .unwrap_or(0);
        self.upsert_pristine(
            peer.stable_id.clone(),
            |memo| {
                let memo_canon = canonical_bytes(memo.node_key);
                let memo_broken = canonical_broken(memo.node_key);
                let same_key = Self::same_pristine_key(
                    is_wire_node,
                    peer.node_key,
                    peer_canon,
                    peer_cofactor_id,
                    memo,
                );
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
                        if let Some(cid) = memo.key_cofactor_id {
                            latch_local.set(Some((cid, memo_canon, memo.expired_at_expiry)));
                        }
                    }
                    broken_out.set(memo_broken);
                } else {
                    *memo = PristinePeer {
                        node_key: stored_peer_key,
                        underlay_addresses: peer.underlay_addresses.clone(),
                        derp_region: peer.derp_region,
                        expired_at_expiry: peer.node_key_expiry,
                        wire_expired: key_wire_latched,
                        key_cofactor_id: peer_cofactor_id,
                        pristine_gen: 0,
                    };
                    if !key_wire_latched && let Some(cid) = peer_cofactor_id {
                        latch_local.set(Some((cid, peer_canon, peer.node_key_expiry)));
                    }
                    first_transition.set(!key_wire_latched && !key_locally_latched);
                }
            },
            || {
                if !key_wire_latched && let Some(cid) = peer_cofactor_id {
                    latch_local.set(Some((cid, peer_canon, peer.node_key_expiry)));
                }
                first_transition.set(!key_wire_latched && !was_known_expired);
                PristinePeer {
                    node_key: stored_peer_key,
                    underlay_addresses: peer.underlay_addresses.clone(),
                    derp_region: peer.derp_region,
                    expired_at_expiry: peer.node_key_expiry,
                    wire_expired: key_wire_latched,
                    key_cofactor_id: peer_cofactor_id,
                    pristine_gen: 0,
                }
            },
        );
        let first_transition = first_transition.get();
        let broken_out = broken_out.get();
        if let Some((cid, canon, exp)) = latch_local.get() {
            self.latch_local_expired_key(cid, canon, exp, prior_tier);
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
#[path = "expiry_tests.rs"]
mod tests;
