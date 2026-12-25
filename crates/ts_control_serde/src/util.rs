//! Serde helpers for control types.

use alloc::{borrow::Cow, string::ToString, vec::Vec};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{
    Deserialize, Deserializer,
    de::{
        DeserializeOwned,
        value::{BytesDeserializer, SeqDeserializer, StrDeserializer},
    },
};

/// Maximum base64 payload bytes accepted in control wire strings (e.g. `PingRequest.Payload`).
pub const MAX_WIRE_BASE64_LEN: usize = 256 * 1024;
/// Maximum comma-separated list length and item count (e.g. `PingRequest.Types`).
pub const MAX_STRING_LIST_BYTES: usize = 4096;
/// Maximum items in [`deserialize_string_list`].
pub const MAX_STRING_LIST_ITEMS: usize = 32;
/// Maximum decoded TKA `MarshaledSignature` byte length.
pub const MAX_MARSHALED_SIGNATURE_BYTES: usize = 64 * 1024;
/// Maximum peer / user-profile / patch elements in a single [`crate::MapResponse`].
pub const MAX_NETMAP_PEERS: usize = 32_768;
/// Maximum peer-ID entries in `PeersRemoved` / `OnlineChange` / `PeerSeenChange`.
pub const MAX_NETMAP_PEER_IDS: usize = 65_536;
/// Maximum compiled packet-filter rules across a [`crate::MapResponse`].
pub const MAX_PACKET_FILTER_RULES: usize = 32_768;
/// Maximum named packet-filter rulesets in `MapResponse.PacketFilters`.
pub const MAX_PACKET_FILTER_SETS: usize = 256;
/// Maximum per-node slice items (`Addresses`, `Endpoints`, `Capabilities`, etc.).
pub const MAX_NODE_SLICE_ITEMS: usize = 1024;
/// Maximum per-node `AllowedIPs` prefixes.
pub const MAX_NODE_ALLOWED_IPS: usize = 4096;
/// Maximum per-node capability keys or tags.
pub const MAX_NODE_SMALL_ITEMS: usize = 256;
/// Maximum wire `ControlDialPlan.Candidates` entries.
pub const MAX_DIAL_PLAN_WIRE_CANDIDATES: usize = 256;
/// Maximum `DNSConfig` slice/route entries and `ExtraRecords`.
pub const MAX_DNS_ITEMS: usize = 4096;
/// Maximum `DNSConfig.ExtraRecords` entries.
pub const MAX_DNS_EXTRA_RECORDS: usize = 16_384;
/// Maximum resolvers inside a single `DNSConfig.Routes` entry.
pub const MAX_DNS_ROUTE_RESOLVERS: usize = 64;
/// Maximum DERP regions or `HomeParams.RegionScore` entries in a `DerpMap`.
pub const MAX_DERP_REGIONS: usize = 256;
/// Maximum DERP servers inside a single `DerpMap` region.
pub const MAX_DERP_NODES_PER_REGION: usize = 64;
/// Maximum entries in `NetInfo.DERPLatency`.
pub const MAX_DERP_LATENCY_ENTRIES: usize = 512;
/// Maximum entries in `ServiceIpMappings` / `ServiceDetails` collections.
pub const MAX_VIP_SERVICES: usize = 1024;
/// Maximum addresses, ports, actions, or attributes on a single `ServiceDetails`.
pub const MAX_VIP_DETAIL_ITEMS: usize = 256;
/// Maximum cumulative `PeersChangedPatch` entries across one [`crate::MapResponse`].
pub const MAX_NETMAP_PATCHES: usize = 4096;
/// Maximum cumulative DNS-config collection entries across one [`crate::MapResponse`].
pub const MAX_NETMAP_DNS_ENTRIES: usize = 32_768;
/// Maximum cumulative `DisplayMessages` entries across one [`crate::MapResponse`].
pub const MAX_NETMAP_DISPLAY_MESSAGES: usize = 256;
/// Maximum cumulative node `CapMap` entries across one [`crate::MapResponse`].
pub const MAX_NETMAP_CAP_MAP_ENTRIES: usize = 16_384;
/// Maximum cumulative peer-ID entries across `PeersRemoved`, `PeerSeenChange`, and `OnlineChange`.
pub const MAX_NETMAP_PEER_ID_ENTRIES: usize = 65_536;
/// Maximum cumulative per-node collection entries across one [`crate::MapResponse`].
pub const MAX_NETMAP_NODE_COLLECTION_ENTRIES: usize = 65_536;
/// Maximum cumulative `NetInfo.DERPLatency` entries across one [`crate::MapResponse`].
pub const MAX_NETMAP_DERP_LATENCY_ENTRIES: usize = 262_144;

/// Cumulative deserialization budget shared by every bounded collection inside a single
/// `MapResponse`.
///
/// Per-field caps alone let a hostile frame stack the same collection type across several
/// fields (e.g. `Peers` + `PeersChanged`, every `DNSConfig` slice, every node `CapMap`) to
/// amplify into unbounded retained allocations. Each bounded helper charges this budget as it
/// finishes a collection, so the whole response fails once any field family exceeds its
/// combined budget — and the failure is flagged so the caller can fail closed instead of
/// keeping a stale filter.
pub struct MapResponseBudget {
    peers: core::sync::atomic::AtomicUsize,
    patches: core::sync::atomic::AtomicUsize,
    dns: core::sync::atomic::AtomicUsize,
    display_messages: core::sync::atomic::AtomicUsize,
    cap_map: core::sync::atomic::AtomicUsize,
    peer_ids: core::sync::atomic::AtomicUsize,
    node_collections: core::sync::atomic::AtomicUsize,
    derp_latency: core::sync::atomic::AtomicUsize,
    overflow: core::sync::atomic::AtomicBool,
}

#[derive(Clone, Copy)]
pub(crate) enum MapBudgetBucket {
    Peers,
    Patches,
    Dns,
    DisplayMessages,
    CapMap,
    PeerIds,
    NodeCollections,
    DerpLatency,
}

impl Default for MapResponseBudget {
    fn default() -> Self {
        Self::new()
    }
}

impl MapResponseBudget {
    /// Create a fresh, empty budget.
    pub const fn new() -> Self {
        Self {
            peers: core::sync::atomic::AtomicUsize::new(0),
            patches: core::sync::atomic::AtomicUsize::new(0),
            dns: core::sync::atomic::AtomicUsize::new(0),
            display_messages: core::sync::atomic::AtomicUsize::new(0),
            cap_map: core::sync::atomic::AtomicUsize::new(0),
            peer_ids: core::sync::atomic::AtomicUsize::new(0),
            node_collections: core::sync::atomic::AtomicUsize::new(0),
            derp_latency: core::sync::atomic::AtomicUsize::new(0),
            overflow: core::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Reset every counter, e.g. before reusing this budget for a new response.
    pub fn reset(&self) {
        self.peers.store(0, core::sync::atomic::Ordering::Relaxed);
        self.patches.store(0, core::sync::atomic::Ordering::Relaxed);
        self.dns.store(0, core::sync::atomic::Ordering::Relaxed);
        self.display_messages
            .store(0, core::sync::atomic::Ordering::Relaxed);
        self.cap_map.store(0, core::sync::atomic::Ordering::Relaxed);
        self.peer_ids
            .store(0, core::sync::atomic::Ordering::Relaxed);
        self.node_collections
            .store(0, core::sync::atomic::Ordering::Relaxed);
        self.derp_latency
            .store(0, core::sync::atomic::Ordering::Relaxed);
        self.overflow
            .store(false, core::sync::atomic::Ordering::Relaxed);
    }

    fn charge(counter: &core::sync::atomic::AtomicUsize, max: usize, n: usize) -> Result<(), ()> {
        counter
            .try_update(
                core::sync::atomic::Ordering::Relaxed,
                core::sync::atomic::Ordering::Relaxed,
                |cur| cur.checked_add(n).filter(|next| *next <= max),
            )
            .map(|_| ())
            .map_err(|_| ())
    }

    pub(crate) fn charge_bucket(
        &self,
        bucket: MapBudgetBucket,
        n: usize,
    ) -> Result<(), &'static str> {
        if n == 0 {
            return Ok(());
        }
        let (counter, max, kind) = match bucket {
            MapBudgetBucket::Peers => (
                &self.peers,
                MAX_NETMAP_PEERS,
                "map response budget exceeded for peers",
            ),
            MapBudgetBucket::Patches => (
                &self.patches,
                MAX_NETMAP_PATCHES,
                "map response budget exceeded for peers_changed_patch",
            ),
            MapBudgetBucket::Dns => (
                &self.dns,
                MAX_NETMAP_DNS_ENTRIES,
                "map response budget exceeded for dns_config",
            ),
            MapBudgetBucket::DisplayMessages => (
                &self.display_messages,
                MAX_NETMAP_DISPLAY_MESSAGES,
                "map response budget exceeded for display_messages",
            ),
            MapBudgetBucket::CapMap => (
                &self.cap_map,
                MAX_NETMAP_CAP_MAP_ENTRIES,
                "map response budget exceeded for cap_map",
            ),
            MapBudgetBucket::PeerIds => (
                &self.peer_ids,
                MAX_NETMAP_PEER_ID_ENTRIES,
                "map response budget exceeded for peer_ids",
            ),
            MapBudgetBucket::NodeCollections => (
                &self.node_collections,
                MAX_NETMAP_NODE_COLLECTION_ENTRIES,
                "map response budget exceeded for node_collections",
            ),
            MapBudgetBucket::DerpLatency => (
                &self.derp_latency,
                MAX_NETMAP_DERP_LATENCY_ENTRIES,
                "map response budget exceeded for derp_latency",
            ),
        };
        match Self::charge(counter, max, n) {
            Ok(()) => Ok(()),
            Err(()) => {
                self.overflow
                    .store(true, core::sync::atomic::Ordering::Relaxed);
                Err(kind)
            }
        }
    }

    /// Human-readable overflow indicator, set once a charge exceeds a bucket's cap.
    pub fn overflow_message(&self) -> Option<&'static str> {
        self.overflow
            .load(core::sync::atomic::Ordering::Relaxed)
            .then_some("map response budget exceeded")
    }
}

/// Ambient budget armed while a `MapResponse` is being deserialized.
///
/// Arming is blocking: a concurrent parse spins until the active scope drops, so every parse is
/// budgeted and the ambient overflow flag always belongs to the parse that set it.
static AMBIENT_MAP_BUDGET: MapResponseBudget = MapResponseBudget::new();
static AMBIENT_MAP_ARMED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Serializes access to the ambient budget. Host builds use a blocking mutex; `no_std` builds
/// fall back to a short-lived atomic spin lock (parses are synchronous and short).
#[cfg(feature = "std")]
mod ambient_scope_lock {
    pub(super) struct AmbientScopeLock(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    pub(super) fn acquire() -> AmbientScopeLock {
        AmbientScopeLock(
            LOCK.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

#[cfg(not(feature = "std"))]
mod ambient_scope_lock {
    use core::sync::atomic::{AtomicBool, Ordering};

    pub(super) struct AmbientScopeLock;

    static LOCK: AtomicBool = AtomicBool::new(false);

    pub(super) fn acquire() -> AmbientScopeLock {
        while LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        AmbientScopeLock
    }

    impl Drop for AmbientScopeLock {
        fn drop(&mut self) {
            LOCK.store(false, Ordering::Release);
        }
    }
}

/// RAII guard arming the ambient [`MapResponseBudget`] for one `MapResponse` deserialization.
pub struct MapResponseBudgetScope {
    armed: bool,
    _lock: ambient_scope_lock::AmbientScopeLock,
}

impl Drop for MapResponseBudgetScope {
    fn drop(&mut self) {
        if self.armed {
            set_ambient_thread_armed(false);
            AMBIENT_MAP_ARMED.store(false, core::sync::atomic::Ordering::Release);
        }
    }
}

#[cfg(feature = "std")]
mod ambient_thread {
    use std::cell::Cell;

    std::thread_local! {
        static ARMED: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn set(armed: bool) {
        ARMED.with(|slot| slot.set(armed));
    }

    pub(super) fn is_armed() -> bool {
        ARMED.with(Cell::get)
    }
}

#[cfg(not(feature = "std"))]
mod ambient_thread {
    pub(super) fn set(_armed: bool) {}
    pub(super) fn is_armed() -> bool {
        true
    }
}

fn set_ambient_thread_armed(armed: bool) {
    ambient_thread::set(armed);
}

fn ambient_thread_is_armed() -> bool {
    ambient_thread::is_armed()
}

/// Arm the ambient budget with fresh counters; returns a guard that disarms on drop.
///
/// If another scope is already active, this blocks on a mutex (sleeping instead of spinning) —
/// every parse gets a fresh, armed budget; a parse that reported the ambient overflow flag is
/// the one that exceeded it.
pub(crate) fn begin_map_response_budget_scope() -> MapResponseBudgetScope {
    let lock = ambient_scope_lock::acquire();
    set_ambient_thread_armed(true);
    AMBIENT_MAP_ARMED.store(true, core::sync::atomic::Ordering::Release);
    AMBIENT_MAP_BUDGET.reset();
    MapResponseBudgetScope {
        armed: true,
        _lock: lock,
    }
}

/// The ambient budget when a scope is armed.
pub(crate) fn ambient_map_response_budget() -> Option<&'static MapResponseBudget> {
    if ambient_thread_is_armed() && AMBIENT_MAP_ARMED.load(core::sync::atomic::Ordering::Acquire) {
        Some(&AMBIENT_MAP_BUDGET)
    } else {
        None
    }
}

/// Whether the most recent ambient parse exceeded its map-response budget.
pub fn ambient_map_response_budget_overflow() -> bool {
    if !ambient_thread_is_armed() || !AMBIENT_MAP_ARMED.load(core::sync::atomic::Ordering::Acquire)
    {
        return false;
    }
    AMBIENT_MAP_BUDGET
        .overflow
        .load(core::sync::atomic::Ordering::Relaxed)
}

/// Whether a deserialization error message was produced by a map-response budget rejection.
/// Unlike [`ambient_map_response_budget_overflow`], this is deterministic: every budget
/// rejection aborts the parse with one of these messages, so callers can classify the error
/// without racing another parse that resets the ambient flag.
pub fn is_map_response_budget_overflow_error(msg: &str) -> bool {
    // Only cumulative map-response budget charges are policy-relevant for fail-closed
    // packet-filter lockdown. Generic per-field cap errors (e.g. an oversized peer Hostinfo,
    // NetInfo, or endpoint list) abort just that map decode and must not latch a permanent
    // filter lockdown (RT1-3).
    msg.contains("map response budget exceeded")
}

/// Deserialize from a string field containing base64 by first decoding the base64, then
/// invoking a [`BytesDeserializer`] to produce a `T`.
pub fn deserialize_base64_string<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let Some(str) = Option::<Cow<'de, str>>::deserialize(deserializer)? else {
        return Ok(None);
    };

    if str.is_empty() {
        Ok(None)
    } else {
        if str.len() > MAX_WIRE_BASE64_LEN {
            return Err(serde::de::Error::custom(
                "base64 wire string exceeds maximum permitted length",
            ));
        }
        let bytes = STANDARD
            .decode(str.as_bytes())
            .map_err(|e| serde::de::Error::custom(e.to_string()))?;
        Ok(Some(T::deserialize(BytesDeserializer::new(&bytes))?))
    }
}

/// Deserialize a comma-delimited string field as `Vec<T>`.
pub fn deserialize_string_list<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let Some(str) = Option::<Cow<'de, str>>::deserialize(deserializer)? else {
        return Ok(Vec::new());
    };
    if str.is_empty() {
        Ok(Vec::new())
    } else {
        if str.len() > MAX_STRING_LIST_BYTES {
            return Err(serde::de::Error::custom(
                "comma-delimited string list exceeds maximum byte length",
            ));
        }
        let mut items = Vec::new();
        for part in str.split(',') {
            if items.len() >= MAX_STRING_LIST_ITEMS {
                return Err(serde::de::Error::custom(
                    "comma-delimited string list exceeds maximum item count",
                ));
            }
            items.push(part);
        }
        Ok(Vec::<T>::deserialize(SeqDeserializer::new(
            items.into_iter(),
        ))?)
    }
}

/// Deserialize a string field as `Option<T>` by treating `null` or the empty string as `None`.
pub fn deserialize_string_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let Some(str) = Option::<Cow<'de, str>>::deserialize(deserializer)? else {
        return Ok(None);
    };
    if str.is_empty() {
        Ok(None)
    } else {
        Ok(Some(T::deserialize(StrDeserializer::new(&str))?))
    }
}

/// Deserialize a Go `tka.MarshaledSignature` (`[]byte`) accepting `null`, base64-encoded JSON
/// strings (Go `encoding/json` default for `[]byte`), or raw JSON byte arrays (`[H-15]`).
pub fn deserialize_marshaled_signature<'de, D>(deserializer: D) -> Result<Cow<'de, [u8]>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(deserialize_opt_marshaled_signature(deserializer)?.unwrap_or(Cow::Borrowed(&[])))
}

/// Optional counterpart to [`deserialize_marshaled_signature`] for `PeerChange.KeySignature`.
pub fn deserialize_opt_marshaled_signature<'de, D>(
    deserializer: D,
) -> Result<Option<Cow<'de, [u8]>>, D::Error>
where
    D: Deserializer<'de>,
{
    struct SigVisitor;

    impl<'de> serde::de::Visitor<'de> for SigVisitor {
        type Value = Option<Cow<'de, [u8]>>;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("null, a base64 signature string, or a byte array")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2>(self, d: D2) -> Result<Self::Value, D2::Error>
        where
            D2: Deserializer<'de>,
        {
            d.deserialize_any(self)
        }

        fn visit_borrowed_bytes<E>(self, v: &'de [u8]) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            if v.len() > MAX_MARSHALED_SIGNATURE_BYTES {
                return Err(E::custom(
                    "marshaled signature exceeds maximum permitted byte length",
                ));
            }
            Ok(Some(Cow::Borrowed(v)))
        }

        fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            if v.len() > MAX_MARSHALED_SIGNATURE_BYTES {
                return Err(E::custom(
                    "marshaled signature exceeds maximum permitted byte length",
                ));
            }
            Ok(Some(Cow::Owned(v.to_vec())))
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            if v.is_empty() {
                return Ok(Some(Cow::Borrowed(&[])));
            }
            let max_b64_len = (MAX_MARSHALED_SIGNATURE_BYTES / 3 + 2) * 4;
            if v.len() > max_b64_len {
                return Err(E::custom(
                    "base64 marshaled signature exceeds maximum permitted length",
                ));
            }
            let decoded = STANDARD
                .decode(v.as_bytes())
                .map_err(|e| E::custom(e.to_string()))?;
            if decoded.len() > MAX_MARSHALED_SIGNATURE_BYTES {
                return Err(E::custom(
                    "marshaled signature exceeds maximum permitted byte length",
                ));
            }
            Ok(Some(Cow::Owned(decoded)))
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let mut out = Vec::with_capacity(
                seq.size_hint()
                    .unwrap_or(0)
                    .min(MAX_MARSHALED_SIGNATURE_BYTES)
                    .min(4096),
            );
            while let Some(b) = seq.next_element::<u8>()? {
                if out.len() >= MAX_MARSHALED_SIGNATURE_BYTES {
                    return Err(serde::de::Error::custom(
                        "marshaled signature byte array exceeds maximum permitted length",
                    ));
                }
                out.push(b);
            }
            Ok(Some(Cow::Owned(out)))
        }
    }

    deserializer.deserialize_option(SigVisitor)
}

/// Produce a deserializer for an optional value of type `$value`. The deserializer for the
/// `$repr` type is run first, then the `$filter_map` fn is used to produce an optional
/// value for the inner `$value` type.
///
/// Intended to be used with types where some range of values is used to indicate
/// optionality, e.g. the empty string, zero, negative numbers, or an explicit sentinel.
///
/// # Examples
///
/// ```rust
/// # use ts_control_serde::mk_option_deserializer;
///
/// mk_option_deserializer!(usize_gt_2, usize, Inner, |val| (val > 2).then_some(Inner(val)));
///
/// #[derive(serde::Deserialize)]
/// struct MyStruct {
///     #[serde(deserialize_with = "usize_gt_2")]
///     value: Option<Inner>
/// }
///
/// #[derive(Debug, PartialEq, serde::Deserialize)]
/// struct Inner(usize);
///
/// let deserialized = serde_json::from_str::<MyStruct>(r#"{"value": 1}"#).unwrap();
/// assert_eq!(deserialized.value, None);
///
/// let deserialized = serde_json::from_str::<MyStruct>(r#"{"value": 4}"#).unwrap();
/// assert_eq!(deserialized.value, Some(Inner(4)));
/// ```
#[macro_export]
macro_rules! mk_option_deserializer {
    ($(#[$meta:meta])* $vis:vis $name:ident, $repr:ty, $value:ty, $filter_map:expr) => {
        $(#[$meta])*
        $vis fn $name<'de, D>(d: D) -> core::result::Result<core::option::Option<$value>, D::Error>
        where
            D: ::serde::Deserializer<'de>,
        {
            use ::serde::Deserialize;

            let v = <$repr>::deserialize(d)?;
            Ok($filter_map(v))
        }
    }
}

crate::mk_option_deserializer!(
    /// Deserialize a derp region id into an optional
    /// [`DerpRegionId`][crate::DerpRegionId]. Zero values are treated as `None`.
    pub derp_region_id, u32, crate::DerpRegionId, |id| {
    core::num::NonZeroU32::new(id).map(crate::DerpRegionId::from)
});

crate::mk_option_deserializer!(
    /// Deserialize a `PeerChange.Cap` capability version into an optional
    /// [`CapabilityVersion`][ts_capability::CapabilityVersion]. A zero value is treated as
    /// `None` ("no change"), mirroring Go's `if pc.Cap != 0` guard in
    /// `control/controlclient/map.go` — without this, a wire `"Cap":0` would deserialize to
    /// `Some(CapabilityVersion(0))` and clobber the peer's real capability version. Reusing
    /// [`CapabilityVersion::new`][ts_capability::CapabilityVersion::new] also folds the other
    /// undefined versions (1, 2, 35) to `None`, which `new` already rejects.
    pub cap_version, u16, ts_capability::CapabilityVersion, |v| {
    ts_capability::CapabilityVersion::new(v)
});

/// Report whether the value is the default for its type.
///
/// Avoid using this function to check large types, as it must actually construct the empty
/// value to perform the check.
pub fn is_default<T>(t: &T) -> bool
where
    T: Default + PartialEq,
{
    t == &T::default()
}

/// Deserialize a field as `T`, treating a wire `null` as `T::default()`.
///
/// Go marshals empty slices/maps as JSON `null` (not `[]`/`{}`) for `omitempty`-tagged fields, and
/// control planes vary in whether they send `null`, `[]`, or omit the field entirely. A plain
/// `#[serde(default)]` covers an *omitted* field but NOT an explicit `null` — serde still tries to
/// deserialize `null` as a sequence/map and fails (`invalid type: null, expected a sequence`). This
/// helper deserializes through `Option<T>` (so `null` → `None`) and unwraps to the default,
/// accepting `null`, the empty container, or a populated one interchangeably.
///
/// Generic over `Deserialize<'de>` (not `DeserializeOwned`) so it works for borrow-bound fields
/// (e.g. `Vec<NodeCap<'a>>`, `ts_capability::node::Map<'a>`) as well as owned ones. Pair with
/// `#[serde(default, deserialize_with = "crate::util::null_to_default")]` so an omitted field also
/// defaults.
pub fn null_to_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Deserialize an `Option<Vec<T>>` with a hard streaming element cap `MAX`, preserving `None`
/// for JSON `null` while rejecting sequences exceeding `MAX` elements before allocating past `MAX`.
pub fn bounded_opt_vec<'de, D, T, const MAX: usize>(
    deserializer: D,
) -> Result<Option<Vec<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct OptVecVisitor<T, const MAX: usize>(core::marker::PhantomData<T>);

    impl<'de, T, const MAX: usize> serde::de::Visitor<'de> for OptVecVisitor<T, MAX>
    where
        T: Deserialize<'de>,
    {
        type Value = Option<Vec<T>>;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("null or a bounded sequence")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2>(self, d: D2) -> Result<Self::Value, D2::Error>
        where
            D2: Deserializer<'de>,
        {
            d.deserialize_seq(self)
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let cap = seq.size_hint().unwrap_or(0).min(MAX).min(1024);
            let mut out = Vec::with_capacity(cap);
            while let Some(elem) = seq.next_element::<T>()? {
                if out.len() >= MAX {
                    return Err(serde::de::Error::custom(
                        "sequence exceeds maximum permitted element count",
                    ));
                }
                out.push(elem);
            }
            Ok(Some(out))
        }
    }

    deserializer.deserialize_option(OptVecVisitor::<T, MAX>(core::marker::PhantomData))
}

/// Deserialize a `Vec<T>` treating JSON `null` as empty and enforcing a hard streaming cap `MAX`.
pub fn bounded_vec_null_to_default<'de, D, T, const MAX: usize>(
    deserializer: D,
) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(bounded_opt_vec::<D, T, MAX>(deserializer)?.unwrap_or_default())
}

/// Deserialize an `Option<BTreeMap<K, V>>` with a hard streaming entry cap `MAX`.
pub fn bounded_opt_btreemap<'de, D, K, V, const MAX: usize>(
    deserializer: D,
) -> Result<Option<alloc::collections::BTreeMap<K, V>>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    struct OptMapVisitor<K, V, const MAX: usize>(core::marker::PhantomData<(K, V)>);

    impl<'de, K, V, const MAX: usize> serde::de::Visitor<'de> for OptMapVisitor<K, V, MAX>
    where
        K: Deserialize<'de> + Ord,
        V: Deserialize<'de>,
    {
        type Value = Option<alloc::collections::BTreeMap<K, V>>;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("null or a bounded map")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2>(self, d: D2) -> Result<Self::Value, D2::Error>
        where
            D2: Deserializer<'de>,
        {
            d.deserialize_map(self)
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            let mut out = alloc::collections::BTreeMap::new();
            let mut visited = 0usize;
            while let Some((k, v)) = map.next_entry::<K, V>()? {
                visited += 1;
                if visited > MAX {
                    return Err(serde::de::Error::custom(
                        "map exceeds maximum permitted entry count",
                    ));
                }
                out.insert(k, v);
            }
            Ok(Some(out))
        }
    }

    deserializer.deserialize_option(OptMapVisitor::<K, V, MAX>(core::marker::PhantomData))
}

/// Deserialize a `BTreeMap<K, V>` treating JSON `null` as empty and enforcing a hard cap `MAX`.
pub fn bounded_btreemap_null_to_default<'de, D, K, V, const MAX: usize>(
    deserializer: D,
) -> Result<alloc::collections::BTreeMap<K, V>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    Ok(bounded_opt_btreemap::<D, K, V, MAX>(deserializer)?.unwrap_or_default())
}

/// Bounded deserializer for `MapResponse.Peers` / `PeersChanged`.
///
/// Charges the ambient [`MapResponseBudget`] Peers bucket, so the two fields combined cannot
/// exceed [`MAX_NETMAP_PEERS`].
pub fn netmap_opt_peers<'de, D, T>(d: D) -> Result<Option<Vec<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct OptPeersVisitor<T>(core::marker::PhantomData<T>);

    impl<'de, T> serde::de::Visitor<'de> for OptPeersVisitor<T>
    where
        T: Deserialize<'de>,
    {
        type Value = Option<Vec<T>>;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("null or a bounded peer sequence")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2>(self, d2: D2) -> Result<Self::Value, D2::Error>
        where
            D2: Deserializer<'de>,
        {
            d2.deserialize_seq(self)
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let Some(first) = seq.next_element::<T>()? else {
                return Ok(Some(Vec::new()));
            };
            let hint = seq.size_hint().unwrap_or(16).clamp(16, 1024);
            let mut out = Vec::with_capacity(hint);
            out.push(first);
            while let Some(elem) = seq.next_element::<T>()? {
                if out.len() >= MAX_NETMAP_PEERS {
                    return Err(serde::de::Error::custom(
                        "sequence exceeds maximum permitted element count",
                    ));
                }
                out.push(elem);
            }
            Ok(Some(out))
        }
    }

    let out = d.deserialize_option(OptPeersVisitor::<T>(core::marker::PhantomData))?;
    if let Some(peers) = &out
        && !peers.is_empty()
        && let Some(budget) = ambient_map_response_budget()
    {
        budget
            .charge_bucket(MapBudgetBucket::Peers, peers.len())
            .map_err(serde::de::Error::custom)?;
    }
    Ok(out)
}

/// Fast ASCII parser for standard wire RFC 3339 UTC timestamps (`"YYYY-MM-DDTHH:MM:SS[.f...]Z"`),
/// falling back to `chrono`'s full parser for non-`Z` offsets, leap seconds, or unusual syntax.
#[inline]
fn parse_rfc3339_utc_fast(s: &str) -> Result<chrono::DateTime<chrono::Utc>, &'static str> {
    let b = s.as_bytes();
    if b.len() >= 20
        && b.len() <= 30
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[b.len() - 1] == b'Z'
    {
        #[inline]
        fn d2(hi: u8, lo: u8) -> Option<u32> {
            let h = hi.wrapping_sub(b'0');
            let l = lo.wrapping_sub(b'0');
            (h < 10 && l < 10).then(|| u32::from(h) * 10 + u32::from(l))
        }
        let year = d2(b[0], b[1]).zip(d2(b[2], b[3])).map(|(a, c)| a * 100 + c);
        let month = d2(b[5], b[6]);
        let day = d2(b[8], b[9]);
        let hour = d2(b[11], b[12]);
        let min = d2(b[14], b[15]);
        let sec = d2(b[17], b[18]);
        let nanos = if b.len() == 20 {
            Some(0u32)
        } else if b[19] == b'.' && b.len() >= 22 {
            let frac = &b[20..b.len() - 1];
            let mut acc = 0u32;
            let mut scale = 100_000_000u32;
            let mut ok = frac.len() <= 9;
            for &ch in frac {
                let d = ch.wrapping_sub(b'0');
                if d >= 10 {
                    ok = false;
                    break;
                }
                acc += u32::from(d) * scale;
                scale /= 10;
            }
            ok.then_some(acc)
        } else {
            None
        };
        if let (Some(y), Some(m), Some(d), Some(hh), Some(mm), Some(ss), Some(ns)) =
            (year, month, day, hour, min, sec, nanos)
            && ss <= 59
            && let Some(date) = chrono::NaiveDate::from_ymd_opt(y as i32, m, d)
            && let Some(dt) = date.and_hms_nano_opt(hh, mm, ss, ns)
        {
            return Ok(dt.and_utc());
        }
    }
    s.parse::<chrono::DateTime<chrono::Utc>>()
        .map_err(|_| "invalid RFC 3339 timestamp")
}

/// Fast `DateTime<Utc>` deserializer using `parse_rfc3339_utc_fast`.
pub fn fast_rfc3339_utc<'de, D>(d: D) -> Result<chrono::DateTime<chrono::Utc>, D::Error>
where
    D: Deserializer<'de>,
{
    struct TsVisitor;
    impl serde::de::Visitor<'_> for TsVisitor {
        type Value = chrono::DateTime<chrono::Utc>;
        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("an RFC 3339 timestamp string")
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            parse_rfc3339_utc_fast(v).map_err(E::custom)
        }
    }
    d.deserialize_str(TsVisitor)
}

/// Fast `Option<DateTime<Utc>>` deserializer using `parse_rfc3339_utc_fast`.
pub fn fast_opt_rfc3339_utc<'de, D>(d: D) -> Result<Option<chrono::DateTime<chrono::Utc>>, D::Error>
where
    D: Deserializer<'de>,
{
    struct OptTsVisitor;
    impl<'de> serde::de::Visitor<'de> for OptTsVisitor {
        type Value = Option<chrono::DateTime<chrono::Utc>>;
        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("null or an RFC 3339 timestamp string")
        }
        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_some<D2: Deserializer<'de>>(self, d2: D2) -> Result<Self::Value, D2::Error> {
            fast_rfc3339_utc(d2).map(Some)
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            parse_rfc3339_utc_fast(v).map(Some).map_err(E::custom)
        }
    }
    d.deserialize_option(OptTsVisitor)
}

/// Bounded deserializer for `MapResponse.PeersRemoved`.
pub fn netmap_opt_peer_ids<'de, D, T>(d: D) -> Result<Option<Vec<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let out = bounded_opt_vec::<D, T, MAX_NETMAP_PEER_IDS>(d)?;
    if let (Some(budget), Some(ids)) = (ambient_map_response_budget(), &out) {
        budget
            .charge_bucket(MapBudgetBucket::PeerIds, ids.len())
            .map_err(serde::de::Error::custom)?;
    }
    Ok(out)
}

/// Bounded `Vec` (`null` -> empty) for `MapResponse.UserProfiles`.
///
/// Charges the ambient [`MapResponseBudget`] Peers bucket so profiles share the `Peers*` family
/// budget.
pub fn netmap_vec_null_to_default<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let out = bounded_vec_null_to_default::<D, T, MAX_NETMAP_PEERS>(d)?;
    if let Some(budget) = ambient_map_response_budget() {
        budget
            .charge_bucket(MapBudgetBucket::Peers, out.len())
            .map_err(serde::de::Error::custom)?;
    }
    Ok(out)
}

/// Bounded `Vec` (`null` -> empty) for `MapResponse.PeersChangedPatch`.
///
/// Unlike the other top-level slices this uses a dedicated cumulative budget
/// ([`MAX_NETMAP_PATCHES`]) so a patch stream cannot piggyback on the `Peers*` budget.
pub fn netmap_patches_null_to_default<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let out = bounded_vec_null_to_default::<D, T, MAX_NETMAP_PATCHES>(d)?;
    if let Some(budget) = ambient_map_response_budget() {
        budget
            .charge_bucket(MapBudgetBucket::Patches, out.len())
            .map_err(serde::de::Error::custom)?;
    }
    Ok(out)
}

/// Bounded `BTreeMap` (`null` -> empty) for `MapResponse.DisplayMessages`.
pub fn display_messages_null_to_default<'de, D, K, V>(
    d: D,
) -> Result<alloc::collections::BTreeMap<K, V>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    let out = bounded_btreemap_null_to_default::<D, K, V, MAX_NETMAP_DISPLAY_MESSAGES>(d)?;
    if let Some(budget) = ambient_map_response_budget() {
        budget
            .charge_bucket(MapBudgetBucket::DisplayMessages, out.len())
            .map_err(serde::de::Error::custom)?;
    }
    Ok(out)
}

/// Bounded `BTreeMap` (`null` -> empty) for `MapResponse` top-level maps (`OnlineChange`, `PeerSeenChange`).
pub fn netmap_btreemap_null_to_default<'de, D, K, V>(
    d: D,
) -> Result<alloc::collections::BTreeMap<K, V>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    let out = bounded_btreemap_null_to_default::<D, K, V, MAX_NETMAP_PEER_IDS>(d)?;
    if let Some(budget) = ambient_map_response_budget() {
        budget
            .charge_bucket(MapBudgetBucket::PeerIds, out.len())
            .map_err(serde::de::Error::custom)?;
    }
    Ok(out)
}

/// Bounded deserializer for `MapResponse.PacketFilter` (`Option<Ruleset>`).
///
/// Uses a streaming [`ts_packetfilter::wire::WireFilterBudget`] so a ruleset whose per-rule
/// fields are individually in bounds still aborts as soon as its cumulative allocations exceed
/// the wire budget. When a `MapResponse` deserialization is in flight the ambient budget is
/// used, so `PacketFilter` + `PacketFilters` share one cumulative budget instead of stacking
/// independent ones.
pub fn netmap_opt_packet_filter<'a, 'de: 'a, D>(
    d: D,
) -> Result<Option<ts_packetfilter::wire::Ruleset<'a>>, D::Error>
where
    D: Deserializer<'de>,
{
    if let Some(budget) = ts_packetfilter::wire::ambient_wire_filter_budget() {
        return serde::de::DeserializeSeed::deserialize(budget.ruleset_seed(), d);
    }
    let budget = ts_packetfilter::wire::WireFilterBudget::new();
    serde::de::DeserializeSeed::deserialize(budget.ruleset_seed(), d)
}

/// Bounded deserializer for `MapResponse.PacketFilters` (`BTreeMap<&str, Option<Ruleset>>`)
/// enforcing both [`MAX_PACKET_FILTER_SETS`] keys and [`MAX_PACKET_FILTER_RULES`] total rules.
///
/// A single [`ts_packetfilter::wire::WireFilterBudget`] is shared across every ruleset in the map
/// so cross-set rule amplification aborts during parsing rather than after materialization.
pub fn bounded_packet_filter_map<'a, 'de: 'a, D>(
    deserializer: D,
) -> Result<ts_packetfilter::wire::Map<'a>, D::Error>
where
    D: Deserializer<'de>,
{
    struct FilterMapVisitor<'a, 'b> {
        budget: &'b ts_packetfilter::wire::WireFilterBudget,
        _marker: core::marker::PhantomData<&'a ()>,
    }

    impl<'de: 'a, 'a, 'b> serde::de::Visitor<'de> for FilterMapVisitor<'a, 'b> {
        type Value = ts_packetfilter::wire::Map<'a>;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("null or a bounded map of named packet filter rulesets")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(alloc::collections::BTreeMap::new())
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(alloc::collections::BTreeMap::new())
        }

        fn visit_some<D2>(self, d: D2) -> Result<Self::Value, D2::Error>
        where
            D2: Deserializer<'de>,
        {
            d.deserialize_map(self)
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            let mut out: ts_packetfilter::wire::Map<'a> = alloc::collections::BTreeMap::new();
            let mut visited_sets = 0usize;
            let mut visited_rules = 0usize;
            while let Some(k) = map.next_key::<&'a str>()? {
                visited_sets += 1;
                if visited_sets > MAX_PACKET_FILTER_SETS {
                    return Err(serde::de::Error::custom(
                        "packet filter wire budget exceeded: PacketFilters map exceeds maximum named ruleset count",
                    ));
                }
                let v: Option<ts_packetfilter::wire::Ruleset<'a>> =
                    map.next_value_seed(self.budget.ruleset_seed())?;
                if let Some(ref rules) = v {
                    visited_rules = visited_rules.saturating_add(rules.len());
                    if visited_rules > MAX_PACKET_FILTER_RULES {
                        return Err(serde::de::Error::custom(
                            "packet filter wire budget exceeded: PacketFilters total rules exceed maximum permitted count",
                        ));
                    }
                }
                out.insert(k, v);
            }
            Ok(out)
        }
    }

    let local_budget = ts_packetfilter::wire::WireFilterBudget::new();
    let budget = ts_packetfilter::wire::ambient_wire_filter_budget().unwrap_or(&local_budget);
    deserializer.deserialize_option(FilterMapVisitor {
        budget,
        _marker: core::marker::PhantomData,
    })
}

/// Bounded `Vec` (`null` -> empty) for per-`Node` slices (`Addresses`, `Endpoints`, etc.).
pub fn node_vec_null_to_default<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let out = bounded_vec_null_to_default::<D, T, MAX_NODE_SLICE_ITEMS>(d)?;
    if !out.is_empty()
        && let Some(budget) = ambient_map_response_budget()
    {
        budget
            .charge_bucket(MapBudgetBucket::NodeCollections, out.len())
            .map_err(serde::de::Error::custom)?;
    }
    Ok(out)
}

/// Bounded `Option<Vec<T>>` for `Node.AllowedIPs`.
pub fn node_opt_allowed_ips<'de, D, T>(d: D) -> Result<Option<Vec<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let out = bounded_opt_vec::<D, T, MAX_NODE_ALLOWED_IPS>(d)?;
    if let Some(items) = &out
        && !items.is_empty()
        && let Some(budget) = ambient_map_response_budget()
    {
        budget
            .charge_bucket(MapBudgetBucket::NodeCollections, items.len())
            .map_err(serde::de::Error::custom)?;
    }
    Ok(out)
}

/// Bounded `Option<Vec<T>>` for `PeerChange.Endpoints` and `HostInfo` slices.
pub fn node_opt_slice<'de, D, T>(d: D) -> Result<Option<Vec<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let out = bounded_opt_vec::<D, T, MAX_NODE_SLICE_ITEMS>(d)?;
    if let Some(items) = &out
        && !items.is_empty()
        && let Some(budget) = ambient_map_response_budget()
    {
        budget
            .charge_bucket(MapBudgetBucket::NodeCollections, items.len())
            .map_err(serde::de::Error::custom)?;
    }
    Ok(out)
}

/// Bounded `Option<Vec<T>>` for small per-node lists (`Tags`, `Health`).
pub fn node_opt_small_vec<'de, D, T>(d: D) -> Result<Option<Vec<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let out = bounded_opt_vec::<D, T, MAX_NODE_SMALL_ITEMS>(d)?;
    if let Some(items) = &out
        && !items.is_empty()
        && let Some(budget) = ambient_map_response_budget()
    {
        budget
            .charge_bucket(MapBudgetBucket::NodeCollections, items.len())
            .map_err(serde::de::Error::custom)?;
    }
    Ok(out)
}

/// Bounded `BTreeMap` (`null` -> empty) for `Node.CapMap`.
///
/// Charges the ambient [`MapResponseBudget`] CapMap bucket so cap maps across every node in a
/// response cannot exceed [`MAX_NETMAP_CAP_MAP_ENTRIES`] combined.
pub fn node_cap_map_null_to_default<'de, D>(d: D) -> Result<ts_capability::node::Map<'de>, D::Error>
where
    D: Deserializer<'de>,
{
    let out = bounded_btreemap_null_to_default::<
        D,
        ts_capability::node::NodeCap<'de>,
        ts_capability::node::Values<'de>,
        MAX_NODE_SMALL_ITEMS,
    >(d)?;
    if !out.is_empty()
        && let Some(budget) = ambient_map_response_budget()
    {
        let values = out
            .values()
            .fold(0usize, |acc, v| acc.saturating_add(v.0.len()));
        budget
            .charge_bucket(MapBudgetBucket::CapMap, out.len().saturating_add(values))
            .map_err(serde::de::Error::custom)?;
    }
    Ok(out)
}

/// Bounded `Option<BTreeMap>` for `PeerChange.CapMap`.
///
/// Charges the ambient [`MapResponseBudget`] CapMap bucket like
/// [`node_cap_map_null_to_default`].
pub fn node_opt_cap_map<'de, D>(d: D) -> Result<Option<ts_capability::node::Map<'de>>, D::Error>
where
    D: Deserializer<'de>,
{
    let out = bounded_opt_btreemap::<
        D,
        ts_capability::node::NodeCap<'de>,
        ts_capability::node::Values<'de>,
        MAX_NODE_SMALL_ITEMS,
    >(d)?;
    if let (Some(budget), Some(map)) = (ambient_map_response_budget(), &out) {
        let values = map
            .values()
            .fold(0usize, |acc, v| acc.saturating_add(v.0.len()));
        budget
            .charge_bucket(MapBudgetBucket::CapMap, map.len().saturating_add(values))
            .map_err(serde::de::Error::custom)?;
    }
    Ok(out)
}

/// Bounded `Vec` (`null` -> empty) for `ControlDialPlan.Candidates`.
pub fn dial_plan_vec_null_to_default<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let out = bounded_vec_null_to_default::<D, T, MAX_DIAL_PLAN_WIRE_CANDIDATES>(d)?;
    if let Some(budget) = ambient_map_response_budget() {
        budget
            .charge_bucket(MapBudgetBucket::NodeCollections, out.len())
            .map_err(serde::de::Error::custom)?;
    }
    Ok(out)
}

/// Bounded `Vec` (`null` -> empty) for `DNSConfig` slices.
///
/// Charges the ambient [`MapResponseBudget`] Dns bucket so every DNS collection in one response
/// cannot exceed [`MAX_NETMAP_DNS_ENTRIES`] combined.
pub fn dns_vec_null_to_default<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let out = bounded_vec_null_to_default::<D, T, MAX_DNS_ITEMS>(d)?;
    if let Some(budget) = ambient_map_response_budget() {
        budget
            .charge_bucket(MapBudgetBucket::Dns, out.len())
            .map_err(serde::de::Error::custom)?;
    }
    Ok(out)
}

/// Bounded `Vec` (`null` -> empty) for `DNSConfig.ExtraRecords`.
///
/// Charges the ambient [`MapResponseBudget`] Dns bucket like [`dns_vec_null_to_default`].
pub fn dns_extra_records_null_to_default<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let out = bounded_vec_null_to_default::<D, T, MAX_DNS_EXTRA_RECORDS>(d)?;
    if let Some(budget) = ambient_map_response_budget() {
        budget
            .charge_bucket(MapBudgetBucket::Dns, out.len())
            .map_err(serde::de::Error::custom)?;
    }
    Ok(out)
}

/// Bounded `BTreeMap` (`null` -> empty) for `DNSConfig.Routes`, capping both outer keys
/// ([`MAX_DNS_ITEMS`]) and each route's inner resolver list ([`MAX_DNS_ROUTE_RESOLVERS`]).
pub fn dns_routes_null_to_default<'de, D, K, V>(
    d: D,
) -> Result<alloc::collections::BTreeMap<K, Option<Vec<V>>>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    struct BoundedResolvers<V>(Option<Vec<V>>);

    impl<'de, V: Deserialize<'de>> Deserialize<'de> for BoundedResolvers<V> {
        fn deserialize<D2>(d2: D2) -> Result<Self, D2::Error>
        where
            D2: Deserializer<'de>,
        {
            bounded_opt_vec::<D2, V, MAX_DNS_ROUTE_RESOLVERS>(d2).map(BoundedResolvers)
        }
    }

    let raw = bounded_btreemap_null_to_default::<D, K, BoundedResolvers<V>, MAX_DNS_ITEMS>(d)?;
    let inner_entries = raw
        .values()
        .map(|BoundedResolvers(v)| v.as_ref().map_or(0, Vec::len))
        .fold(0usize, |acc, n| acc.saturating_add(n));
    let total_entries = raw.len().saturating_add(inner_entries);
    if let Some(budget) = ambient_map_response_budget() {
        budget
            .charge_bucket(MapBudgetBucket::Dns, total_entries)
            .map_err(serde::de::Error::custom)?;
    }
    Ok(raw
        .into_iter()
        .map(|(k, BoundedResolvers(v))| (k, v))
        .collect())
}

/// Bounded `BTreeMap` (`null` -> empty) for `DerpMap.Regions` and `HomeParams.RegionScore`.
pub fn derp_map_regions_null_to_default<'de, D, K, V>(
    d: D,
) -> Result<alloc::collections::BTreeMap<K, V>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    let out = bounded_btreemap_null_to_default::<D, K, V, MAX_DERP_REGIONS>(d)?;
    if let Some(budget) = ambient_map_response_budget() {
        budget
            .charge_bucket(MapBudgetBucket::NodeCollections, out.len())
            .map_err(serde::de::Error::custom)?;
    }
    Ok(out)
}

/// Bounded `Vec` (`null` -> empty) for `Region.Nodes`.
pub fn derp_region_nodes_null_to_default<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let out = bounded_vec_null_to_default::<D, T, MAX_DERP_NODES_PER_REGION>(d)?;
    if let Some(budget) = ambient_map_response_budget() {
        budget
            .charge_bucket(MapBudgetBucket::NodeCollections, out.len())
            .map_err(serde::de::Error::custom)?;
    }
    Ok(out)
}

/// Bounded `Option<BTreeMap>` for `NetInfo.DERPLatency`.
pub fn net_info_opt_derp_latency<'de, D, K, V>(
    d: D,
) -> Result<Option<alloc::collections::BTreeMap<K, V>>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    let out = bounded_opt_btreemap::<D, K, V, MAX_DERP_LATENCY_ENTRIES>(d)?;
    if let (Some(budget), Some(latency)) = (ambient_map_response_budget(), &out) {
        budget
            .charge_bucket(MapBudgetBucket::DerpLatency, latency.len())
            .map_err(serde::de::Error::custom)?;
    }
    Ok(out)
}

/// Bounded `BTreeMap` (`null` -> empty) for `ServiceIpMappings` (capping both service count and
/// per-service IP address count).
pub fn service_ip_mappings_null_to_default<'de, D, K, V>(
    d: D,
) -> Result<alloc::collections::BTreeMap<K, Vec<V>>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    struct BoundedIpVec<V>(Vec<V>);

    impl<'de, V: Deserialize<'de>> Deserialize<'de> for BoundedIpVec<V> {
        fn deserialize<D2>(d2: D2) -> Result<Self, D2::Error>
        where
            D2: Deserializer<'de>,
        {
            bounded_vec_null_to_default::<D2, V, MAX_VIP_DETAIL_ITEMS>(d2).map(BoundedIpVec)
        }
    }

    let raw = bounded_btreemap_null_to_default::<D, K, BoundedIpVec<V>, MAX_VIP_SERVICES>(d)?;
    let inner_entries = raw
        .values()
        .map(|BoundedIpVec(v)| v.len())
        .fold(0usize, |acc, n| acc.saturating_add(n));
    if let Some(budget) = ambient_map_response_budget() {
        budget
            .charge_bucket(
                MapBudgetBucket::NodeCollections,
                raw.len().saturating_add(inner_entries),
            )
            .map_err(serde::de::Error::custom)?;
    }
    Ok(raw.into_iter().map(|(k, BoundedIpVec(v))| (k, v)).collect())
}

/// Bounded `Vec` (`null` -> empty) for `ServiceDetails.{addrs, ports, actions}`.
pub fn vip_detail_vec_null_to_default<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let out = bounded_vec_null_to_default::<D, T, MAX_VIP_DETAIL_ITEMS>(d)?;
    if let Some(budget) = ambient_map_response_budget() {
        budget
            .charge_bucket(MapBudgetBucket::NodeCollections, out.len())
            .map_err(serde::de::Error::custom)?;
    }
    Ok(out)
}

/// Bounded `BTreeMap` (`null` -> empty) for `ServiceAction.attributes`.
pub fn vip_detail_map_null_to_default<'de, D, K, V>(
    d: D,
) -> Result<alloc::collections::BTreeMap<K, V>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    let out = bounded_btreemap_null_to_default::<D, K, V, MAX_VIP_DETAIL_ITEMS>(d)?;
    if let Some(budget) = ambient_map_response_budget() {
        budget
            .charge_bucket(MapBudgetBucket::NodeCollections, out.len())
            .map_err(serde::de::Error::custom)?;
    }
    Ok(out)
}

/// Bounded `BTreeMap` (`null` -> empty) for `DNSConfig` maps.
///
/// Charges the ambient [`MapResponseBudget`] Dns bucket like [`dns_vec_null_to_default`].
pub fn dns_btreemap_null_to_default<'de, D, K, V>(
    d: D,
) -> Result<alloc::collections::BTreeMap<K, V>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    let out = bounded_btreemap_null_to_default::<D, K, V, MAX_DNS_ITEMS>(d)?;
    if let Some(budget) = ambient_map_response_budget() {
        budget
            .charge_bucket(MapBudgetBucket::Dns, out.len())
            .map_err(serde::de::Error::custom)?;
    }
    Ok(out)
}
