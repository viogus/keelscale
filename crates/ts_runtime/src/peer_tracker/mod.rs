//! Peer delta update tracking.

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::Arc,
};

use tokio::sync::watch;
use ts_control::{ExpiryManager, Node, UserId, UserProfile};
use ts_keys::{DiscoPublicKey, NodePublicKey};
use ts_transport::PeerId;

use crate::{
    Error,
    actor::{Actor, ActorRef, Context, Message, ReplySender},
    dataplane::PeerDiscoKeyAdvertisement,
    direct::DiscoKeyObserved,
    env::Env,
    status::StatusNode,
};

mod peer_db;

pub use peer_db::{DiscoKeyMatch, PeerDb};

/// Whether `key` is the all-zero disco key, which Go spells `key.DiscoPublic.IsZero()` and treats
/// everywhere as "this peer has no disco key" rather than as a usable key.
fn disco_key_is_zero(key: &DiscoPublicKey) -> bool {
    key.to_bytes() == [0u8; DiscoPublicKey::KEY_LEN_BYTES]
}

/// The local wall clock as a UTC timestamp.
///
/// chrono is built without its `clock` feature in this workspace, so derive it from `SystemTime`
/// the same way the control runner and the ssh-policy paths do. A clock before the Unix epoch
/// (unrepresentable) falls back to the epoch itself, which the expiry pass then refuses as being
/// before its hardcoded epoch — fail-safe: flag nothing rather than expire everything.
fn local_now() -> chrono::DateTime<chrono::Utc> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| chrono::DateTime::from_timestamp(d.as_secs() as i64, d.subsec_nanos()))
        .unwrap_or_default()
}

/// The two disco keys a peer can present, and which of them is currently active — Go
/// [`magicsock.endpointDisco`] (`wgengine/magicsock/endpoint.go`).
///
/// A peer's disco key reaches us from two independent sources: **control**, in a netmap node or a
/// `PeersChangedPatch`, and the **peer itself**, in a TSMP disco-key advertisement carried inside
/// the WireGuard tunnel. Go keeps both side by side on the endpoint, and so do we, because control
/// is the slower of the two: an advertisement exists precisely to cover the window where control has
/// not caught up with the peer's current key, so collapsing the two into one field would let the
/// next map poll overwrite a freshly-learned key with control's stale one — losing the feature's own
/// motivating case.
///
/// Only one key is active for sending at a time ([`key`](Self::key)). That active key is what the
/// peer db carries in [`Node::disco_key`], which is this fork's live lookup for every direct-path
/// consumer (`direct::DiscoPeerLookup` resolves against it, and `PeerDb`'s disco index is built from
/// it) — the stand-in for Go's per-endpoint `disco` pointer.
///
/// [`magicsock.endpointDisco`]: https://github.com/tailscale/tailscale/blob/49e148c4a30b4f8098f69468fd27a7021d85ea02/wgengine/magicsock/endpoint.go
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct EndpointDisco {
    /// The key learned from control (Go `endpointDisco.controlKey`).
    control: Option<DiscoPublicKey>,
    /// The key learned from a TSMP advertisement (Go `endpointDisco.tsmpKey`).
    tsmp: Option<DiscoPublicKey>,
    /// Whether [`tsmp`](Self::tsmp) is the active key (Go `endpointDisco.tsmpActive`).
    tsmp_active: bool,
    /// Whether [`tsmp`](Self::tsmp) has been cryptographically proven by inbound disco traffic
    /// (`observe_disco_key`), distinguishing verified keys from unverified TSMP pre-claims.
    tsmp_verified: bool,
}

impl EndpointDisco {
    /// The key currently regarded as active — Go `endpointDisco.key()`.
    fn key(&self) -> Option<DiscoPublicKey> {
        if self.tsmp_active {
            self.tsmp
        } else {
            self.control
        }
    }

    /// The control-learned key, active or not — Go `endpointDisco.keyFromControl()`.
    fn key_from_control(&self) -> Option<DiscoPublicKey> {
        self.control
    }

    /// The TSMP-learned key, active or not — Go `endpointDisco.keyFromTSMP()`.
    fn key_from_tsmp(&self) -> Option<DiscoPublicKey> {
        self.tsmp
    }

    /// The TSMP-learned key only if proven by inbound disco (`check_and_update`).
    fn verified_tsmp_key(&self) -> Option<DiscoPublicKey> {
        self.tsmp.filter(|_| self.tsmp_verified)
    }

    fn update_from_control(&mut self, key: Option<DiscoPublicKey>) {
        self.control = key;
        self.tsmp_active = self.tsmp_active || key.is_none();
        self.tsmp_verified =
            (self.tsmp_verified || (key.is_some() && self.tsmp == key)) && self.tsmp.is_some();
    }

    /// Replace the TSMP-learned key, leaving the control-learned key in place — Go
    /// `endpoint.updateTSMPDiscoKey`.
    fn update_from_tsmp(&mut self, key: Option<DiscoPublicKey>) {
        self.tsmp = key;
        self.tsmp_active = key.is_some();
        self.tsmp_verified = key.is_some() && self.control == key;
    }

    /// The peer's other known key: the slot that is not active, when it holds a key that differs
    /// from the active one.
    ///
    /// This is what makes ingress under the peer's *other* key resolvable
    /// ([`PeerDb::set_inactive_disco_key`]). `None` when the inactive slot is empty or holds the
    /// same key as the active one — there is no second key to accept in either case.
    fn inactive_key(&self) -> Option<DiscoPublicKey> {
        let inactive = if self.tsmp_active {
            self.control
        } else {
            self.tsmp
        };

        inactive.filter(|k| Some(*k) != self.key())
    }

    /// Accept `key` as this peer's, switching the active slot to it when it is the currently
    /// *inactive* one — Go [`endpoint.checkAndUpdateDiscoKey`].
    ///
    /// Called with the sender key of a disco frame we have opened, which proves the sender holds
    /// that key's private half. Receiving under a key is therefore demonstrative: it is what the
    /// peer is actually using, so upstream makes it the key we send to as well.
    ///
    /// Returns `None` when `key` belongs to **neither** slot — the refusal that is the whole
    /// security value of the check, and the reason this is not simply "trust whatever key opened".
    /// Otherwise `Some(changed)`, where `changed` reports whether the active key moved (and so
    /// whether the direct path built under the old one has to be invalidated).
    ///
    /// [`endpoint.checkAndUpdateDiscoKey`]: https://github.com/tailscale/tailscale/blob/9ea7cba44591e0cd840c6c94d23274dd222059bf/wgengine/magicsock/endpoint.go
    fn check_and_update(
        &mut self,
        key: DiscoPublicKey,
        node_key_authenticated: bool,
    ) -> Option<(bool, bool)> {
        if self.key() == Some(key) {
            let verified_changed = if node_key_authenticated
                && self.tsmp_active
                && self.tsmp == Some(key)
                && !self.tsmp_verified
            {
                self.tsmp_verified = true;
                true
            } else {
                false
            };
            return Some((false, verified_changed));
        }

        // Do not let an unauthenticated frame demote an already-verified active TSMP key (`RT2 #3`).
        if !node_key_authenticated && self.tsmp_active && self.tsmp_verified {
            return None;
        }

        // Not the active key. Go's compare-and-swap on `tsmpActive`: whichever slot holds it
        // becomes the active one. Control's slot is tried first only for determinism — the two
        // holding the same key is already handled by the equality check above.
        if self.control == Some(key) {
            self.tsmp_active = false;
            return Some((true, false));
        }
        if self.tsmp == Some(key) {
            self.tsmp_active = true;
            let verified_changed = if node_key_authenticated && !self.tsmp_verified {
                self.tsmp_verified = true;
                true
            } else {
                false
            };
            return Some((true, verified_changed));
        }

        None
    }

    /// No key material from either source — Go nils out the endpoint's `disco` pointer here.
    fn is_empty(&self) -> bool {
        self.control.is_none() && self.tsmp.is_none()
    }
}

/// Actor that tracks peer delta updates and emits new states.
pub struct PeerTracker {
    peer_db: PeerDb,
    seen_state_update: bool,
    seen_live_peer_snapshot: bool,
    has_live_peers: bool,
    pending_requests: Vec<Pending>,
    /// Latest peer snapshot, published on every netmap update so embedders can watch for peer
    /// changes ([`WatchNetmap`]).
    peer_watch: watch::Sender<Vec<StatusNode>>,
    /// Accumulated netmap user profiles (`MapResponse.UserProfiles`), keyed by user id, joined
    /// against a node's [`Node::user_id`](ts_control::Node::user_id) to resolve the owning user's
    /// login/display name for a [`WhoIs`](crate::status::WhoIs). Control sends these incrementally
    /// (only new/changed profiles per response), so this map **accumulates** across updates rather
    /// than being replaced — a peer upserted in one response may reference a profile delivered in an
    /// earlier one.
    user_profiles: HashMap<UserId, UserProfile>,
    /// Per-peer disco-key provenance ([`EndpointDisco`]), keyed by the peer's node key.
    ///
    /// Go keeps this on the magicsock `endpoint`, which the peer map keys by node key; here the peer
    /// db stores control's [`Node`] verbatim, so the second key (and which of the two is active)
    /// lives beside it. Keying by node key reproduces Go's lifetime exactly: the state is dropped
    /// when the peer leaves the netmap, and a peer that ROTATES its node key gets a fresh entry —
    /// Go builds it a new endpoint, so a key learned over TSMP under the old node key is never
    /// carried onto the new one. [`prune_endpoint_disco`](PeerTracker::prune_endpoint_disco) does
    /// the dropping.
    endpoint_disco: HashMap<NodePublicKey, EndpointDisco>,
    /// Tracks which `StableNodeId` owns each `endpoint_disco` entry so a reused `NodePublicKey`
    /// under a different `StableNodeId` cannot inherit a prior peer's disco state.
    endpoint_disco_owners: HashMap<NodePublicKey, ts_control::StableNodeId>,
    /// Process-wide self disco key and its cofactor ID captured from `env.keys.disco_keys.public`
    /// so self-key checks work even before `self_node` arrives or omits `disco_key` (`Dual 3A #7`).
    self_disco_pub: DiscoPublicKey,
    self_disco_cofactor: Option<[u8; 32]>,
    /// O(1) index of active non-expired, non-unsigned disco cofactor IDs to owning `NodePublicKey`
    /// (`Dual 3A #2`, `Red-Team 3 #1`).
    disco_cofactors: HashMap<[u8; 32], HashSet<NodePublicKey>>,
    /// Bounded memoized canonical contributory X25519 cofactor IDs for disco keys so repeated
    /// netmap/TSMP/delta passes avoid redundant Curve25519 scalar multiplications.
    disco_cofactor_cache: HashMap<DiscoPublicKey, Option<[u8; 32]>>,
    /// Per-peer TSMP `DiscoKeyAdvertisement` / `DiscoKeyObserved` token bucket (`burst = 4`,
    /// `refill = 1 / 5s`) so alternating advertisements cannot churn `PeerDb` or host routes.
    tsmp_disco_rates: HashMap<PeerId, (u64, std::time::Instant)>,
    /// Node-key expiry enforcement — Go `ipnlocal.expiryManager` (`ipn/ipnlocal/expiry.go`).
    ///
    /// Holds the local-to-control clock delta (fed from `MapResponse.ControlTime`) and the set of
    /// peers already flagged, and is the thing that actually rewrites an expired peer. It lives
    /// here because the peer db is this fork's netmap: every site that installs a peer goes through
    /// [`upsert_from_control`](PeerTracker::upsert_from_control), so putting the pass there is what
    /// makes "no peer is ever installed unflagged" true by construction rather than by review.
    expiry: ExpiryManager,
    /// The most recent self node control sent, kept only so it can be folded into
    /// [`ExpiryManager::next_peer_expiry`] exactly as Go folds in `nm.SelfNode` — this node's own
    /// key expiry must arm the timer too. Never entered into the peer db (self is not a peer) and
    /// never flagged here: the self-expiry *decision* is the control runner's (`expiry_action`).
    self_node: Option<Node>,
    /// The armed expiry timer — Go `LocalBackend.nmExpiryTimer`.
    ///
    /// Sleeps until the soonest future key expiry across the peers and the self node, then sends
    /// [`ExpiryTimerFired`] so expiry is re-evaluated **when it happens** rather than whenever the
    /// next netmap arrives. Re-armed (and the old one aborted) after every netmap and after every
    /// firing. Aborting rather than letting a stale timer run is this fork's equivalent of Go's
    /// `numClientStatusCalls` generation check.
    expiry_timer: Option<tokio::task::JoinHandle<()>>,
    env: Env,
}

impl PeerTracker {
    fn peer_by_name_opt(&self, name: &str) -> Option<&Node> {
        // Canonicalization (case + trailing dot) is handled inside the name index lookup.
        self.peer_db
            .get(&name)
            .filter(|(id, node)| !node.unsigned_peer_api_only && self.peer_db.is_node_owner(*id))
            .map(|(_id, node)| node)
    }

    fn peer_by_tailnet_ip_opt(&self, ip: IpAddr) -> Option<&Node> {
        self.peer_db
            .get(&ip)
            .filter(|(id, node)| !node.unsigned_peer_api_only && self.peer_db.is_node_owner(*id))
            .map(|(_id, node)| node)
    }

    /// Build the peer entries for a [`Status`](crate::Status) snapshot from the current peer db.
    ///
    /// Connectivity fields (`cur_addr`/`relay`) are left at their `from_node` defaults (`None`) here:
    /// this is the live-watch/hot path and must stay magicsock-free and synchronous. The explicit
    /// [`GetStatus`] snapshot enriches them ([`status_peers_with_ids`](Self::status_peers_with_ids)).
    fn status_peers(&self) -> Vec<StatusNode> {
        self.peer_db
            .peers()
            .values()
            .map(|n| StatusNode::from_node(n))
            .collect()
    }

    /// Like [`status_peers`](Self::status_peers) but pairs each entry with its [`PeerId`], so the
    /// caller can join per-peer connectivity (the direct manager's `best_addrs`, keyed by `PeerId`)
    /// onto the `StatusNode` before returning it. Order is unspecified (a `HashMap` walk).
    fn status_peers_with_ids(&self) -> Vec<(PeerId, StatusNode)> {
        self.peer_db
            .peers()
            .iter()
            .map(|(id, node)| (*id, StatusNode::from_node(node)))
            .collect()
    }

    fn whois_opt(&self, addr: std::net::SocketAddr) -> Option<crate::status::WhoIs> {
        let ip = crate::status::whois_addr(addr);
        let (id, node) = self.peer_db.get(&ip)?;
        if !self.peer_db.is_tunnel_peer_owner(id) {
            return None;
        }
        let node = node.clone();
        // Join the node's owning user id against the accumulated UserProfiles table. `None` when
        // control sent no profile for that user (e.g. tagged nodes with no human owner, or a
        // profile not yet delivered). The whole profile is handed over, not a flattened label:
        // `WhoIs` is what an embedder authorises on, and `UserProfile::groups` is the only owner
        // attribute it cannot re-derive from the netmap itself.
        let user_profile = self.resolve_user_profile(node.user_id);
        Some(crate::status::WhoIs::from_node_with_profile(
            node,
            user_profile,
        ))
    }

    /// Merge a response's `MapResponse.UserProfiles` into the accumulated table, keyed by user id.
    ///
    /// Control sends profiles incrementally — only new or changed ones per response — so this
    /// **accumulates**: a profile already held for a user id that this response does not restate
    /// stays, and one it does restate is replaced wholesale (control's newer copy wins, including
    /// a group list that shrank). Bounded to [`MAX_USER_PROFILES`] to prevent unbounded cross-frame
    /// memory growth.
    fn accumulate_user_profiles(&mut self, profiles: &[UserProfile]) {
        const MAX_USER_PROFILES: usize = 16_384;
        for profile in profiles {
            if self.user_profiles.contains_key(&profile.id)
                || self.user_profiles.len() < MAX_USER_PROFILES
            {
                self.user_profiles.insert(profile.id, profile.clone());
            }
        }
    }

    /// Reclaim stale user profiles when a full peer set replaces the netmap, retaining profiles
    /// still referenced by active peers, `self_node`, or the current frame's updates.
    fn prune_user_profiles(&mut self, frame_profiles: &[UserProfile]) {
        if self.user_profiles.is_empty() {
            return;
        }
        let mut active_uids =
            HashSet::with_capacity(self.peer_db.peers().len() + frame_profiles.len() + 1);
        if let Some(me) = self.self_node.as_ref() {
            active_uids.insert(me.user_id);
        }
        for p in frame_profiles {
            active_uids.insert(p.id);
        }
        for p in self.peer_db.peers().values() {
            active_uids.insert(p.user_id);
        }
        self.user_profiles
            .retain(|uid, _| active_uids.contains(uid));
    }

    /// Resolve a user id to its profile from the accumulated profile table.
    fn resolve_user_profile(&self, user_id: UserId) -> Option<UserProfile> {
        self.user_profiles.get(&user_id).cloned()
    }
}

impl Actor for PeerTracker {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;
        env.subscribe::<PeerDiscoKeyAdvertisement>(&slf).await?;
        env.subscribe::<DiscoKeyObserved>(&slf).await?;
        env.subscribe::<SetControlTimeFloor>(&slf).await?;

        let (peer_watch, _) = watch::channel(Vec::new());

        let self_disco_pub = env.keys.disco_keys.public;
        let self_disco_cofactor = ts_keys::x25519_cofactor_id(&self_disco_pub.to_bytes());
        Ok(Self {
            peer_db: PeerDb::default(),
            pending_requests: Default::default(),
            seen_state_update: false,
            seen_live_peer_snapshot: false,
            has_live_peers: true,
            peer_watch,
            user_profiles: HashMap::new(),
            endpoint_disco: HashMap::new(),
            endpoint_disco_owners: HashMap::new(),
            self_disco_pub,
            self_disco_cofactor,
            disco_cofactors: HashMap::new(),
            disco_cofactor_cache: HashMap::new(),
            tsmp_disco_rates: HashMap::new(),
            expiry: ExpiryManager::new(),
            self_node: None,
            expiry_timer: None,
            env,
        })
    }
}

enum Pending {
    PeerByName(PeerByName, ReplySender<Option<Node>>),
    AcceptedRoute(PeerByAcceptedRoute, ReplySender<Vec<Node>>),
    TailnetIp(PeerByTailnetIp, ReplySender<Option<Node>>),
    Status(ReplySender<Vec<(PeerId, StatusNode)>>),
    WhoIs(Whois, ReplySender<Option<crate::status::WhoIs>>),
}

/// Bound the pre-netmap pending request queue so a local caller cannot grow it without limit.
const MAX_PENDING_REQUESTS: usize = 1024;

// For messages with arguments, a struct is generated with the args as fields. They aren't
// documented, and we can't apply attributes directly to the fields. Hence, wrap in a module where
// docs are turned off everywhere.
#[allow(missing_docs)]
mod msg_impl {
    use std::net::IpAddr;

    use crate::actor::DelegatedReply;

    use super::*;

    #[derive(Debug, Clone)]
    pub struct PeerByName {
        pub name: String,
    }

    #[derive(Debug, Clone, Copy)]
    pub struct PeerByAcceptedRoute {
        pub ip: IpAddr,
    }

    #[derive(Debug, Clone, Copy)]
    pub struct PeerByTailnetIp {
        pub ip: IpAddr,
    }

    #[derive(Debug, Clone, Copy)]
    pub struct GetStatus;

    #[derive(Debug, Clone, Copy)]
    pub struct AllPeers;

    #[derive(Debug, Clone, Copy)]
    pub struct TunnelOwnerPeers;

    #[derive(Debug, Clone, Copy)]
    pub struct LocalTailnet;

    #[derive(Debug, Clone)]
    pub struct PeerByStableId {
        pub stable_id: ts_control::StableNodeId,
    }

    #[derive(Debug, Clone, Copy)]
    pub struct PeerByNodeKey {
        pub key: NodePublicKey,
    }

    #[derive(Debug, Clone, Copy)]
    pub struct PeerByDiscoKey {
        pub key: DiscoPublicKey,
    }

    #[derive(Debug, Clone, Copy)]
    pub struct Whois {
        pub addr: std::net::SocketAddr,
    }

    #[derive(Debug, Clone, Copy)]
    pub struct ResolveUserProfile {
        pub user_id: ts_control::UserId,
    }

    #[derive(Debug, Clone, Copy)]
    pub struct WatchNetmap;

    impl PeerTracker {
        /// Lookup a peer by name.
        ///
        /// Waits until we've received at least one peer update from control.
        pub async fn peer_by_name(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Option<Node>>>,
            name: String,
        ) -> DelegatedReply<Option<Node>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if !self.seen_state_update {
                tracing::debug!(query = name, "no peer state seen yet, queueing request");

                self.queue_pending(Pending::PeerByName(PeerByName { name }, sender));

                return deleg;
            }

            sender.send(self.peer_by_name_opt(&name).cloned());

            deleg
        }

        /// Lookup all peers that accept packets addressed to the given IP.
        ///
        /// This includes the peer's tailnet address and any subnet routes it provides. Only
        /// the peers with the most specific subnet route match that covers `ip` will be
        /// returned.
        ///
        /// E.g., suppose:
        ///
        /// - We're querying for `10.1.2.3`
        /// - `PeerA` and `PeerB` have accepted routes for `10.1.2.0/24`
        /// - `PeerC` has an accepted route for `10.1.0.0/16`
        ///
        /// Only `PeerA` and `PeerB` will be returned, since they have the most specific
        /// prefix match.
        pub fn peer_by_accepted_route(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Vec<Node>>>,
            ip: IpAddr,
        ) -> DelegatedReply<Vec<Node>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if !self.seen_state_update {
                tracing::debug!(query = %ip, "no peer state seen yet, queueing request");

                self.queue_pending(Pending::AcceptedRoute(PeerByAcceptedRoute { ip }, sender));

                return deleg;
            }

            sender.send(
                self.peer_db
                    .get_route(ip.into())
                    .filter(|(id, _node)| self.peer_db.is_tunnel_peer_owner(*id))
                    .map(|(_id, node)| node.clone())
                    .collect(),
            );

            deleg
        }

        /// Lookup the peer that has the given tailnet IP address.
        pub fn peer_by_tailnet_ip(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Option<Node>>>,
            ip: IpAddr,
        ) -> DelegatedReply<Option<Node>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if !self.seen_state_update {
                tracing::debug!(query = %ip, "no peer state seen yet, queueing request");

                self.queue_pending(Pending::TailnetIp(PeerByTailnetIp { ip }, sender));

                return deleg;
            }

            sender.send(self.peer_by_tailnet_ip_opt(ip).cloned());

            deleg
        }

        /// Build the peer entries of a [`Status`](crate::Status) snapshot, each paired with its
        /// [`PeerId`] so [`Runtime::status`](crate::Runtime::status) can join per-peer connectivity
        /// (`cur_addr`/`relay`) from the direct manager before returning. The self node is *not*
        /// included here (it lives in the control runner); `Runtime::status` combines both and drops
        /// the ids.
        ///
        /// Waits until we've received at least one peer update from control.
        pub fn get_status(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Vec<(PeerId, StatusNode)>>>,
        ) -> DelegatedReply<Vec<(PeerId, StatusNode)>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if !self.seen_state_update {
                tracing::debug!("no peer state seen yet, queueing status request");
                self.queue_pending(Pending::Status(sender));
                return deleg;
            }

            sender.send(self.status_peers_with_ids());

            deleg
        }

        /// Return every known peer's full domain [`Node`] (not the lossy [`StatusNode`]).
        ///
        /// Used by `Runtime::file_targets`, which needs the full node
        /// (peerAPI address, owning user id, cap map) to compute Taildrop send targets. The self node
        /// is not included (it lives in the control runner). Returns empty before the first netmap —
        /// the natural "not connected yet" analog (an immediate answer, no queueing needed: callers
        /// that need a populated list await `Running` first).
        pub fn all_peers(&self) -> Vec<Node> {
            self.peer_db
                .peers()
                .values()
                .map(|n| (**n).clone())
                .collect()
        }

        pub fn tunnel_owner_peers(&self) -> Vec<Node> {
            self.peer_db
                .peers()
                .iter()
                .filter(|(id, _)| self.peer_db.is_tunnel_peer_owner(**id))
                .map(|(_, n)| (**n).clone())
                .collect()
        }

        /// Look up a peer by its control-assigned stable node id ([`Node::stable_id`]).
        ///
        /// The lookup a caller holding an older [`Node`] snapshot uses to refresh it before acting
        /// on it — notably the Taildrop send path (`tailscale::Device::send_file`), which must not
        /// dial a peer this node has since flagged expired. `None` means the db holds no peer with
        /// that id: either it has left the tailnet, or no netmap has arrived yet.
        ///
        /// Answers immediately in both cases; unlike [`PeerByName`] it does **not** queue until the
        /// first peer update. A caller that already holds a snapshot has one to fall back on, and
        /// blocking a send behind a netmap that may never come would be worse than answering from
        /// what is known.
        pub fn peer_by_stable_id(&self, stable_id: ts_control::StableNodeId) -> Option<Node> {
            self.peer_db.get(&stable_id).map(|(_id, node)| node.clone())
        }

        /// Non-queuing lookup of an active peer by its WireGuard [`NodePublicKey`].
        ///
        /// Used by the DERP admission path (`VerifyPeerKey`): answers `None` immediately before
        /// control delivers the first netmap update so admission fails closed instead of parking on
        /// `pending_requests`.
        pub fn peer_by_node_key(&self, key: NodePublicKey) -> Option<Node> {
            if !self.has_live_peers {
                return None;
            }
            self.peer_db
                .get(&key)
                .filter(|(id, _)| self.peer_db.is_tunnel_peer_owner(*id))
                .map(|(_id, node)| node.clone())
        }

        /// Non-queuing lookup of an active tunnel peer by its active or inactive [`DiscoPublicKey`].
        pub fn peer_by_disco_key(&self, key: DiscoPublicKey) -> Option<Node> {
            if !self.has_live_peers {
                return None;
            }
            self.peer_db
                .peer_by_known_disco_key(&key)
                .filter(|(id, node, _)| {
                    !node.expired
                        && !node.unsigned_peer_api_only
                        && self.peer_db.is_tunnel_peer_owner(*id)
                })
                .map(|(_, node, _)| node.clone())
        }

        /// Resolve which node owns a tailnet source address.
        ///
        /// Maps the source IP of `addr` to the owning node via the tailnet-IP index, returning a
        /// [`WhoIs`](crate::WhoIs). The port is ignored (a tailnet IP uniquely identifies a node).
        ///
        /// The resulting [`WhoIs`](crate::WhoIs) carries no user/login or capability data: this
        /// fork's domain [`Node`] does not retain those wire fields. See the
        /// [`status`](crate::status) module docs for the gap.
        ///
        /// Waits until we've received at least one peer update from control.
        pub fn whois(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Option<crate::status::WhoIs>>>,
            addr: std::net::SocketAddr,
        ) -> DelegatedReply<Option<crate::status::WhoIs>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if !self.seen_state_update {
                tracing::debug!(query = %addr, "no peer state seen yet, queueing whois request");
                self.queue_pending(Pending::WhoIs(Whois { addr }, sender));
                return deleg;
            }

            sender.send(self.whois_opt(addr));

            deleg
        }

        /// Subscribe to netmap peer-change events.
        ///
        /// Returns a [`watch::Receiver`] whose value is the current set of peer
        /// [`StatusNode`]s, updated on every netmap state update from control. Embedders can await
        /// changes via [`watch::Receiver::changed`] to react to peers joining, leaving, or changing.
        ///
        /// The receiver's initial value is the peer set at subscription time (empty before the
        /// first netmap update). This is a peer-only view; combine with the self node from
        /// [`Runtime::status`](crate::Runtime::status) when a full snapshot is needed.
        pub fn watch_netmap(&self) -> watch::Receiver<Vec<StatusNode>> {
            self.peer_watch.subscribe()
        }
    }

    impl Message<PeerByName> for PeerTracker {
        type Reply = DelegatedReply<Option<Node>>;

        async fn handle(
            &mut self,
            msg: PeerByName,
            ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            self.peer_by_name(ctx, msg.name).await
        }
    }

    impl Message<PeerByAcceptedRoute> for PeerTracker {
        type Reply = DelegatedReply<Vec<Node>>;

        async fn handle(
            &mut self,
            msg: PeerByAcceptedRoute,
            ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            self.peer_by_accepted_route(ctx, msg.ip)
        }
    }

    impl Message<PeerByTailnetIp> for PeerTracker {
        type Reply = DelegatedReply<Option<Node>>;

        async fn handle(
            &mut self,
            msg: PeerByTailnetIp,
            ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            self.peer_by_tailnet_ip(ctx, msg.ip)
        }
    }

    impl Message<GetStatus> for PeerTracker {
        type Reply = DelegatedReply<Vec<(PeerId, StatusNode)>>;

        async fn handle(
            &mut self,
            _: GetStatus,
            ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            self.get_status(ctx)
        }
    }

    impl Message<AllPeers> for PeerTracker {
        type Reply = Vec<Node>;

        async fn handle(
            &mut self,
            _: AllPeers,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            self.all_peers()
        }
    }

    impl Message<TunnelOwnerPeers> for PeerTracker {
        type Reply = Vec<Node>;

        async fn handle(
            &mut self,
            _: TunnelOwnerPeers,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            self.tunnel_owner_peers()
        }
    }

    impl Message<PeerByStableId> for PeerTracker {
        type Reply = Option<Node>;

        async fn handle(
            &mut self,
            msg: PeerByStableId,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            self.peer_by_stable_id(msg.stable_id)
        }
    }

    impl Message<PeerByNodeKey> for PeerTracker {
        type Reply = Option<Node>;

        async fn handle(
            &mut self,
            msg: PeerByNodeKey,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            self.peer_by_node_key(msg.key)
        }
    }

    impl Message<PeerByDiscoKey> for PeerTracker {
        type Reply = Option<Node>;

        async fn handle(
            &mut self,
            msg: PeerByDiscoKey,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            self.peer_by_disco_key(msg.key)
        }
    }

    impl Message<Whois> for PeerTracker {
        type Reply = DelegatedReply<Option<crate::status::WhoIs>>;

        async fn handle(
            &mut self,
            msg: Whois,
            ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            self.whois(ctx, msg.addr)
        }
    }

    impl Message<ResolveUserProfile> for PeerTracker {
        type Reply = Option<UserProfile>;

        async fn handle(
            &mut self,
            msg: ResolveUserProfile,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            self.resolve_user_profile(msg.user_id)
        }
    }

    impl Message<WatchNetmap> for PeerTracker {
        type Reply = watch::Receiver<Vec<StatusNode>>;

        async fn handle(
            &mut self,
            _: WatchNetmap,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            self.watch_netmap()
        }
    }

    impl Message<LocalTailnet> for PeerTracker {
        type Reply = Option<String>;

        async fn handle(
            &mut self,
            _: LocalTailnet,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            self.peer_db.local_tailnet().map(str::to_owned)
        }
    }
}

pub use msg_impl::*;

#[derive(Debug, Clone)]
pub(crate) struct PeerState {
    #[allow(unused)]
    pub deletions: HashSet<PeerId>,
    #[allow(unused)]
    pub upserts: HashSet<PeerId>,
    pub peers: Arc<PeerDb>,
    /// Control's `silent-disco` node attribute, read off the **self** node
    /// ([`ts_control::Node::silent_disco`]) and carried with the peer snapshot so
    /// [`crate::direct::DirectManager`] can push it onto the magicsock.
    ///
    /// It rides this message rather than a channel of its own because that is the shape it has
    /// upstream: Go hands `debugFlagsLocked().heartbeatDisabled` to `endpoint.updateFromNode` while
    /// applying the netmap, so the flag and the peer set land on the endpoints together. A snapshot
    /// published for some other reason (a disco-key switch, an expiry, a TKA eviction) carries the
    /// attribute's current value too, which is harmless — the push is idempotent.
    /// Whether this snapshot originates from an unvalidated disk-cached netmap replay (`[H-10]`).
    pub from_cache: bool,
    pub silent_disco: bool,
    /// `true` iff this snapshot only reflects peer `online` liveness transitions (`OnlineChange`)
    /// with zero key, endpoint, route, tailnet, or expiry modifications (`RES-10`).
    pub liveness_only: bool,
}

/// Persisted monotonic `ControlTime` watermark delivered to `PeerTracker` on boot (`[H-02]`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct SetControlTimeFloor(pub chrono::DateTime<chrono::Utc>);

impl Message<SetControlTimeFloor> for PeerTracker {
    type Reply = ();

    async fn handle(&mut self, msg: SetControlTimeFloor, _ctx: &mut Context<Self, Self::Reply>) {
        self.expiry.set_min_control_time_floor(msg.0);
    }
}

impl Message<Arc<ts_control::StateUpdate>> for PeerTracker {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        // Wall clock for everything below, sampled once so one response is evaluated at one
        // instant. chrono is built without its `clock` feature in this workspace, so `local_now`
        // derives it from `SystemTime` the same way the control runner / ssh-policy paths do.
        let now = local_now();

        // Update local tailnet domain BEFORE applying peer updates/resets so bare-hostname
        // indexing in `PeerDb::name_idx` immediately scopes against `self_node.tailnet`.
        let mut tailnet_changed = false;
        if let Some(self_node) = msg.node.as_ref() {
            self.self_node = Some(self_node.clone());
            tailnet_changed = self.peer_db.set_local_tailnet(self_node.tailnet.clone());
            if tailnet_changed {
                self.reconcile_tailnet_ownership_change();
            }
        }

        // Track whether peers came strictly from cached netmap replay so `DirectManager` never
        // dials UDP/STUN/relay on unvalidated cached endpoints before live control sends a full
        // peer snapshot or opens a new map session (`[H-10]`).
        let was_live_peers = self.has_live_peers;
        let mut cleared_cached_deletions = HashSet::default();
        if msg.from_cache && !self.seen_live_peer_snapshot {
            self.has_live_peers = false;
        } else if !msg.from_cache
            && (matches!(msg.peer_update, Some(ts_control::PeerUpdate::Full(_)))
                || msg.new_map_session)
        {
            if msg.new_map_session
                && !matches!(msg.peer_update, Some(ts_control::PeerUpdate::Full(_)))
            {
                let (_, del) =
                    self.apply_peer_update(&ts_control::PeerUpdate::Full(Vec::new()), now);
                cleared_cached_deletions = del;
            }
            self.seen_live_peer_snapshot = true;
            self.has_live_peers = true;
        }
        let became_live_peers = !was_live_peers && self.has_live_peers;

        // Accumulate user profiles first — control sends them incrementally and a response may
        // carry profiles with no peer delta (or peers that reference a profile from an earlier
        // response), so this must happen before the no-peer-update early return below.
        self.accumulate_user_profiles(&msg.user_profiles);

        // Record control's own clock BEFORE anything reads expiry — Go `onControlTime`, delivered
        // to the expiry manager as its own event. From here on every expiry comparison is made
        // against control's time, not this host's, so a node with a skewed clock neither expires
        // peers early nor misses that they expired at all.
        if let Some(control_time) = msg.control_time {
            let delta = self.expiry.on_control_time(control_time, now);
            if !delta.is_zero() {
                tracing::debug!(
                    delta_secs = delta.num_seconds(),
                    "control's clock differs from ours; expiry is judged against control's time"
                );
            }
        }
        // Always re-evaluate live peers (`[H-11]`, `RT1 H-02`) even when `control_time` is absent,
        // so peers expiring during the timer slack window or after host suspend are flagged before
        // `rearm_expiry_timer` runs.
        let clock_expired_upserts = self.reevaluate_expiry(now);

        // Self node is updated above before applying peer updates/resets so `PeerDb` scopes
        // bare-hostname indices accurately; nothing left to do here.

        // Apply the standalone online/last-seen delta maps (channels C/D, `MapResponse.OnlineChange`
        // / `PeerSeenChange`). These arrive keyed by control node id and may ride a response that
        // carries NO `peer_update` (a bare online flip is the common case), so they must be applied
        // *before* the no-peer-update early return — otherwise online status freezes at the last
        // full-node/patch value. Each entry only ever *sets* a value (never back to unknown).
        // `now` (above) is also the wall clock for a `PeerSeenChange: true` (Go uses `clock.Now()`).
        let (online_changed, seen_changed) =
            self.apply_liveness_changes(&msg.online_change, &msg.peer_seen_change, now);

        if msg.peer_update.is_none() && msg.peer_patches.is_empty() {
            // No peer set or patch, so the peer expiries are unchanged — but the self node or the
            // clock delta may have moved, so the timer still has to be re-aimed.
            self.rearm_expiry_timer(now, ctx.actor_ref());

            // A response carrying the self node is a full netmap even without `Peers`: control
            // omits the field when the peer list is empty (`omitempty`), so a node that may see no
            // peers never gets a peer set at all. Its (empty) peer state is known now; don't keep
            // peer queries waiting for a peer set that will never come.
            if msg.node.is_some() && !self.seen_state_update {
                self.service_pending_requests();
                self.peer_watch.send_replace(self.status_peers());
            }

            // No peer set or patch this response. If a liveness delta, `ControlTime` expiry
            // pass, or cached-peer clear mutated the netmap, publish the refreshed snapshot.
            if became_live_peers {
                self.prune_user_profiles(&msg.user_profiles);
            }
            let structural_change = tailnet_changed
                || !clock_expired_upserts.is_empty()
                || !cleared_cached_deletions.is_empty()
                || became_live_peers;
            if online_changed || structural_change {
                let mut publish_upserts = clock_expired_upserts;
                if tailnet_changed {
                    publish_upserts.extend(self.peer_db.peers().keys().copied());
                }
                let liveness_only = online_changed && !structural_change;
                self.service_pending_requests();
                self.peer_watch.send_replace(self.status_peers());
                if let Err(e) = self
                    .env
                    .publish(Arc::new(PeerState {
                        upserts: publish_upserts,
                        deletions: cleared_cached_deletions,
                        peers: Arc::new(self.peer_db.clone()),
                        from_cache: !self.has_live_peers,
                        silent_disco: self.silent_disco(),
                        liveness_only,
                    }))
                    .await
                {
                    tracing::error!(error = %e, "publishing liveness-only peer state update");
                }
            } else if seen_changed {
                // Pure `PeerSeenChange`: refresh local `watch_netmap` status subscribers without
                // broadcasting a full `PeerState` across dataplane/route/BART actors (`RES-10`).
                self.service_pending_requests();
                self.peer_watch.send_replace(self.status_peers());
            }
            return;
        }

        // Apply the whole-node peer set (if any) FIRST, then the field-level patches on top —
        // mirroring Go's `controlclient` order (`Peers*` then `PeersChangedPatch`). A response may
        // carry either, both, or (with a liveness-only delta) neither. Merge the upsert/deletion sets
        // so the published `PeerState` reflects every node touched by both passes; a node both
        // upserted by the set and patched stays in `upserts` (the patch removes it from `deletions`).
        let (mut upserts, mut deletions) = msg
            .peer_update
            .as_ref()
            .map(|u| self.apply_peer_update(u, now))
            .unwrap_or_default();
        if !cleared_cached_deletions.is_empty() {
            for id in &upserts {
                cleared_cached_deletions.remove(id);
            }
            deletions.extend(cleared_cached_deletions);
        }

        if matches!(msg.peer_update, Some(ts_control::PeerUpdate::Full(_))) {
            self.prune_user_profiles(&msg.user_profiles);
        }

        if !msg.peer_patches.is_empty() {
            // `apply_peer_patch_set`, not `apply_peer_patches`: control can switch this node off
            // the incremental path with the `disable-delta-updates` node attribute, in which case
            // the same patches are applied as a full netmap update instead of as mutations.
            let (patch_upserts, patch_deletions) =
                self.apply_peer_patch_set(&msg.peer_patches, now);
            // A patch can evict a node the set just upserted (TKA rejection after key rotation), or
            // re-admit/patch one not in the set — reconcile so each id lands in exactly one set.
            for id in &patch_upserts {
                deletions.remove(id);
            }
            for id in &patch_deletions {
                upserts.remove(id);
            }
            upserts.extend(patch_upserts);
            deletions.extend(patch_deletions);
        }

        for id in clock_expired_upserts {
            if !deletions.contains(&id) {
                upserts.insert(id);
            }
        }
        if tailnet_changed {
            for &id in self.peer_db.peers().keys() {
                if !deletions.contains(&id) {
                    upserts.insert(id);
                }
            }
        }

        tracing::debug!(
            n_upsert = upserts.len(),
            n_delete = deletions.len(),
            peer_count = self.peer_db.peers().len(),
            "new peer state"
        );

        // Aim the timer at the soonest expiry in the peer set this response just installed — Go
        // `setControlClientStatusLocked`, which stops the old timer and starts a new one on every
        // netmap. Peers already past their expiry were flagged on the way in, so what is left is
        // strictly in the future.
        self.rearm_expiry_timer(now, ctx.actor_ref());

        self.service_pending_requests();

        // Publish the latest peer snapshot to netmap watchers. `send_replace` keeps the receiver's
        // value current even when there are no subscribers, so a late subscriber sees fresh state.
        self.peer_watch.send_replace(self.status_peers());

        if let Err(e) = self
            .env
            .publish(Arc::new(PeerState {
                upserts,
                deletions,
                peers: Arc::new(self.peer_db.clone()),
                from_cache: !self.has_live_peers,
                silent_disco: self.silent_disco(),
                liveness_only: false,
            }))
            .await
        {
            tracing::error!(error = %e, "publishing peer state update");
        }
    }
}

impl Message<PeerDiscoKeyAdvertisement> for PeerTracker {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: PeerDiscoKeyAdvertisement,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        if !self.learn_disco_key(msg.peer, msg.key) {
            return;
        }

        // The key changed, so republish: the direct-path machinery resolves a peer's disco key out
        // of the published `PeerState` snapshot (`direct::DiscoPeerLookup`), which is the whole
        // point of learning it — it is what lets disco reach this peer without waiting for a
        // netmap update. Go does the equivalent by writing the key straight into the magicsock
        // endpoint and re-keying its peer map.
        self.peer_watch.send_replace(self.status_peers());

        if let Err(e) = self
            .env
            .publish(Arc::new(PeerState {
                upserts: HashSet::from_iter([msg.peer]),
                deletions: HashSet::default(),
                peers: Arc::new(self.peer_db.clone()),
                from_cache: !self.has_live_peers,
                silent_disco: self.silent_disco(),
                liveness_only: false,
            }))
            .await
        {
            tracing::error!(error = %e, "publishing peer state after a TSMP disco-key advertisement");
        }
    }
}

impl Message<DiscoKeyObserved> for PeerTracker {
    type Reply = ();

    async fn handle(&mut self, msg: DiscoKeyObserved, _ctx: &mut Context<Self, Self::Reply>) {
        if !self.observe_disco_key(msg.peer, msg.key, msg.node_key_authenticated) {
            return;
        }

        // The active key moved, so republish. This is the *same* channel a TSMP advertisement and a
        // netmap disco-key change use, and it is what makes the direct manager invalidate the
        // trusted path built under the old key: it diffs consecutive snapshots
        // (`direct::disco_key_rotations`) and calls `MagicSock::changed_active_disco` — this fork's
        // `endpoint.changedActiveDiscoLocked`, which Go likewise reaches from
        // `checkAndUpdateDiscoKey`. Keeping the switch and the invalidation on one path is why the
        // switch is done here rather than on the packet path that spotted it.
        self.peer_watch.send_replace(self.status_peers());

        if let Err(e) = self
            .env
            .publish(Arc::new(PeerState {
                upserts: HashSet::from_iter([msg.peer]),
                deletions: HashSet::default(),
                peers: Arc::new(self.peer_db.clone()),
                from_cache: !self.has_live_peers,
                silent_disco: self.silent_disco(),
                liveness_only: false,
            }))
            .await
        {
            tracing::error!(error = %e, "publishing peer state after a disco active-key switch");
        }
    }
}

/// Internal self-message: the armed expiry timer fired — the soonest key expiry the peer set knew
/// about has now passed, so expiry must be re-evaluated.
///
/// This is the whole point of the timer (Go `LocalBackend.nmExpiryTimer` →
/// `handleNetmapExpiry`): without it a peer whose key expires between two netmaps stays fully
/// configured — endpoints, DERP home, live node key — until control happens to send another
/// response, which on a steady map poll may be a long time.
///
/// Upstream `0640312e5` had to fix this path, because the timer there closed over the netmap
/// captured when it was armed and reinstalling that stale copy rolled back any delta that arrived
/// meanwhile; the fix re-reads live peer state before reinstalling. Here the pass reads the peer db
/// — the live state — directly, so there is no captured copy to roll anything back.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ExpiryTimerFired;

impl Message<ExpiryTimerFired> for PeerTracker {
    type Reply = ();

    async fn handle(&mut self, _msg: ExpiryTimerFired, ctx: &mut Context<Self, Self::Reply>) {
        let now = local_now();
        let upserts = self.reevaluate_expiry(now);

        // Re-aim at the next expiry after this one, whether or not anything was flagged: a timer
        // that fired early (clock skew, or the slack) must not be the last one armed.
        self.rearm_expiry_timer(now, ctx.actor_ref());

        if upserts.is_empty() {
            return;
        }

        // A newly expired peer lost its endpoints, its DERP home and its node key, so the
        // dataplane, route updater and source filter all have to see the new snapshot — the same
        // publish the netmap handler does after a peer set changes.
        self.service_pending_requests();
        self.peer_watch.send_replace(self.status_peers());

        if let Err(e) = self
            .env
            .publish(Arc::new(PeerState {
                upserts,
                deletions: HashSet::default(),
                peers: Arc::new(self.peer_db.clone()),
                from_cache: !self.has_live_peers,
                silent_disco: self.silent_disco(),
                liveness_only: false,
            }))
            .await
        {
            tracing::error!(error = %e, "publishing peer state after a peer key expired");
        }
    }
}

/// Ask the peer tracker to re-broadcast its current peer snapshot on the bus, without any peer
/// change. Sent after a runtime preference change so the route updater and source filter (both
/// `Arc<PeerState>` subscribers) re-resolve against the new value immediately, rather than waiting
/// for the next netmap update: `Device::set_exit_node` (new exit-node selector) and
/// `Device::set_accept_routes` (new accept-routes flag) both send it.
#[derive(Debug, Clone, Copy)]
pub struct RepublishState;

impl Message<RepublishState> for PeerTracker {
    type Reply = ();

    async fn handle(&mut self, _msg: RepublishState, _ctx: &mut Context<Self, Self::Reply>) {
        // An empty upsert/deletion set: this is a re-broadcast of the unchanged peer set, not a
        // delta. Subscribers recompute their routes/filters against the current peers and the
        // (just-updated) runtime preferences (exit-node selector, accept-routes flag).
        if let Err(e) = self
            .env
            .publish(Arc::new(PeerState {
                upserts: HashSet::default(),
                deletions: HashSet::default(),
                peers: Arc::new(self.peer_db.clone()),
                from_cache: !self.has_live_peers,
                silent_disco: self.silent_disco(),
                liveness_only: false,
            }))
            .await
        {
            tracing::error!(error = %e, "re-publishing peer state after a runtime preference change");
        }
    }
}

impl PeerTracker {
    /// Learn a peer's disco key from a TSMP disco-key advertisement, returning whether the
    /// advertisement was applied.
    ///
    /// Go [`magicsock.Conn.HandleDiscoKeyAdvertisement`], reduced to the state this fork keeps:
    /// Go stores the learned key on the magicsock endpoint and re-keys its peer map, whereas here
    /// the peer db's `disco_key` (and its disco index) *is* the live lookup every direct-path
    /// consumer reads. The key is recorded in the peer's [`EndpointDisco`] TSMP slot — never on top
    /// of control's — and the peer db then carries whichever of the two is active, so the next
    /// netmap cannot silently undo it ([`upsert_from_control`](Self::upsert_from_control)).
    ///
    /// The three refusals are Go's, in Go's order:
    ///
    /// 1. **A zero key is never learned.** Go checks it twice — `tstun` publishes only
    ///    `if !Key.IsZero()`, and `HandleDiscoKeyAdvertisement` rejects it again. The dataplane
    ///    already dropped it here too; this is the second check, kept because the cost of getting
    ///    it wrong is a peer bound to an unusable key.
    /// 2. **An unknown peer is ignored** (Go: "endpoint not found for node"). An advertisement
    ///    never creates a peer — only control does — so one that arrives before or after the
    ///    peer's netmap entry is a no-op, exactly like a `PeersChangedPatch` for an unknown node.
    /// 3. **An unchanged key is a no-op**, so a peer re-advertising the key we already hold costs
    ///    no upsert and no republish (Go counts this as
    ///    `magicsock_tsmp_disco_key_advertisement_unchanged` and returns). "Unchanged" is measured
    ///    against the **TSMP-learned** key (Go compares `epDisco.keyFromTSMP()`), NOT against the
    ///    effective one: an advertisement that merely restates what control already told us is new
    ///    information — it is the peer itself confirming the key — so it is recorded as the active
    ///    TSMP key and survives control later dropping or contradicting it.
    ///
    /// The tailnet-lock gate is deliberately *not* re-run: unlike a `PeersChangedPatch`, an
    /// advertisement cannot touch the node key or its TKA signature — only the disco key — so the
    /// peer-trust decision that admitted this node is unchanged by definition.
    ///
    /// [`magicsock.Conn.HandleDiscoKeyAdvertisement`]: https://github.com/tailscale/tailscale/blob/49e148c4a30b4f8098f69468fd27a7021d85ea02/wgengine/magicsock/magicsock.go
    fn try_take_disco_switch_token(&mut self, peer: PeerId) -> bool {
        const TSMP_BURST_MT: u64 = 4_000;
        const TSMP_REFILL_MT_PER_SEC: u64 = 200;
        const MAX_TSMP_RATE_ENTRIES: usize = 4_096;
        let now = std::time::Instant::now();
        if !self.tsmp_disco_rates.contains_key(&peer)
            && self.tsmp_disco_rates.len() >= MAX_TSMP_RATE_ENTRIES
            && let Some(oldest) = self
                .tsmp_disco_rates
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(&k, _)| k)
        {
            self.tsmp_disco_rates.remove(&oldest);
        }
        let entry = self
            .tsmp_disco_rates
            .entry(peer)
            .or_insert((TSMP_BURST_MT, now));
        let elapsed_ms = now
            .saturating_duration_since(entry.1)
            .as_millis()
            .min(60_000) as u64;
        if elapsed_ms > 0 {
            let added = elapsed_ms
                .saturating_mul(TSMP_REFILL_MT_PER_SEC)
                .saturating_div(1_000);
            if added > 0 {
                entry.0 = entry.0.saturating_add(added).min(TSMP_BURST_MT);
                entry.1 = now;
            }
        }
        if entry.0 < 1_000 {
            return false;
        }
        entry.0 -= 1_000;
        true
    }

    fn cached_disco_cofactor(&mut self, dk: &DiscoPublicKey) -> Option<[u8; 32]> {
        const MAX_DISCO_COFACTOR_CACHE: usize = 32_768;
        if let Some(&cached) = self.disco_cofactor_cache.get(dk) {
            return cached;
        }
        let bytes = dk.to_bytes();
        let cid = if !disco_key_is_zero(dk) && ts_keys::is_canonical_x25519_public(&bytes) {
            ts_keys::x25519_cofactor_id(&bytes)
        } else {
            None
        };
        if self.disco_cofactor_cache.len() >= MAX_DISCO_COFACTOR_CACHE {
            self.disco_cofactor_cache.clear();
        }
        self.disco_cofactor_cache.insert(*dk, cid);
        cid
    }

    fn effective_self_disco_with_cid(&mut self) -> Option<(DiscoPublicKey, [u8; 32])> {
        if let Some(dk) = self.self_node.as_ref().and_then(|me| me.disco_key)
            && let Some(cid) = self.cached_disco_cofactor(&dk)
        {
            return Some((dk, cid));
        }
        let pub_dk = self.self_disco_pub;
        self.cached_disco_cofactor(&pub_dk).map(|cid| (pub_dk, cid))
    }

    /// Normalize a disco key arriving from control: all-zero, non-canonical, low-order, or
    /// self-equivalent keys mean "absent" (`[H-05]`).
    pub(super) fn disco_key_from_control_cached(
        &mut self,
        key: Option<DiscoPublicKey>,
    ) -> Option<(DiscoPublicKey, [u8; 32])> {
        let dk = key?;
        let cid = self.cached_disco_cofactor(&dk)?;
        let self_disco = self.effective_self_disco_with_cid();
        if self.self_disco_cofactor == Some(cid)
            || self_disco.is_some_and(|(_, self_cid)| self_cid == cid)
        {
            return None;
        }
        Some((dk, cid))
    }

    fn rebuild_disco_cofactors(&mut self) {
        self.disco_cofactors.clear();
        let active_keys: Vec<(NodePublicKey, DiscoPublicKey)> = self
            .endpoint_disco
            .iter()
            .filter(|&(nk, _)| {
                self.peer_db.get(nk).is_some_and(|(id, n)| {
                    self.peer_db.is_tunnel_peer_owner(id)
                        && self.endpoint_disco_owners.get(nk) == Some(&n.stable_id)
                })
            })
            .flat_map(|(&nk, ep)| {
                [ep.key_from_control(), ep.key_from_tsmp()]
                    .into_iter()
                    .flatten()
                    .map(move |dk| (nk, dk))
            })
            .collect();
        for (nk, dk) in active_keys {
            if let Some(cid) = self.cached_disco_cofactor(&dk) {
                self.disco_cofactors.entry(cid).or_default().insert(nk);
            }
        }
    }

    fn disco_cofactor_conflicts_other(&self, cid: [u8; 32], self_nk: NodePublicKey) -> bool {
        self.disco_cofactors
            .get(&cid)
            .is_some_and(|owners| owners.iter().any(|&nk| nk != self_nk))
    }

    fn track_disco_cofactors(
        &mut self,
        nk: NodePublicKey,
        prev: Option<EndpointDisco>,
        next: EndpointDisco,
    ) {
        if prev == Some(next) {
            return;
        }
        if let Some(p) = prev {
            for dk in [p.key_from_control(), p.key_from_tsmp()]
                .into_iter()
                .flatten()
            {
                if let Some(cid) = self.cached_disco_cofactor(&dk)
                    && let Some(owners) = self.disco_cofactors.get_mut(&cid)
                {
                    owners.remove(&nk);
                    if owners.is_empty() {
                        self.disco_cofactors.remove(&cid);
                    }
                }
            }
        }
        for dk in [next.key_from_control(), next.key_from_tsmp()]
            .into_iter()
            .flatten()
        {
            if let Some(cid) = self.cached_disco_cofactor(&dk) {
                self.disco_cofactors.entry(cid).or_default().insert(nk);
            }
        }
    }

    fn learn_disco_key(&mut self, peer: PeerId, key: DiscoPublicKey) -> bool {
        if disco_key_is_zero(&key) || !ts_keys::is_canonical_x25519_public(&key.to_bytes()) {
            tracing::debug!(
                ?peer,
                "TSMP-advertised disco key is zero, non-canonical, or low-order; ignoring"
            );
            return false;
        }

        let Some((_id, existing)) = self.peer_db.get(&peer) else {
            tracing::debug!(
                ?peer,
                "TSMP disco-key advertisement for unknown peer; ignoring"
            );
            return false;
        };
        if existing.expired
            || existing.unsigned_peer_api_only
            || !self.peer_db.is_tunnel_peer_owner(peer)
        {
            tracing::debug!(
                ?peer,
                expired = existing.expired,
                unsigned = existing.unsigned_peer_api_only,
                "ignoring TSMP disco-key advertisement from expired, unsigned, or non-owner peer"
            );
            return false;
        }
        if self
            .endpoint_disco_owners
            .get(&existing.node_key)
            .is_some_and(|sid| sid != &existing.stable_id)
        {
            return false;
        }
        let node_key = existing.node_key;
        let node = existing.clone();
        // Fast-path unchanged-key and rate-limit strictly BEFORE X25519 cofactor scalar mults
        // (`Dual 3A #2`, `Red-Team 3 #1`).
        if self
            .endpoint_disco
            .get(&node_key)
            .and_then(EndpointDisco::key_from_tsmp)
            == Some(key)
        {
            tracing::trace!(?peer, "TSMP-advertised disco key is unchanged");
            return false;
        }
        if !self.try_take_disco_switch_token(peer) {
            tracing::debug!(?peer, "rate-limiting rapid TSMP disco-key rotation");
            return false;
        }
        let Some(key_cid) = self.cached_disco_cofactor(&key) else {
            return false;
        };
        let self_dk = self.effective_self_disco_with_cid();
        let matches_self = self.self_disco_cofactor == Some(key_cid)
            || self_dk.is_some_and(|(my_dk, my_cid)| my_dk == key || my_cid == key_cid);
        if matches_self {
            tracing::debug!(
                ?peer,
                "TSMP-advertised disco key matches self or torsion variant; ignoring"
            );
            return false;
        }
        if let Some(ctl_dk) = self.control_disco_key(&node_key, &node.stable_id)
            && ctl_dk != key
            && self.cached_disco_cofactor(&ctl_dk) == Some(key_cid)
        {
            tracing::debug!(
                ?peer,
                "ignoring TSMP disco key sharing cofactor with peer's control key"
            );
            return false;
        }
        if self.disco_cofactor_conflicts_other(key_cid, node_key) {
            tracing::warn!(
                ?peer,
                %key,
                "ignoring TSMP disco-key advertisement attempting to claim another peer's disco key"
            );
            return false;
        }

        let prev_disco = self.endpoint_disco.get(&node_key).copied();
        let disco = self.endpoint_disco.entry(node_key).or_default();
        self.endpoint_disco_owners
            .insert(node_key, node.stable_id.clone());
        disco.update_from_tsmp(Some(key));
        let disco = *disco;
        self.track_disco_cofactors(node_key, prev_disco, disco);
        self.store_disco(&node, disco);

        tracing::info!(
            ?peer,
            stable_id = ?node.stable_id,
            %key,
            "learned peer disco key from a TSMP advertisement"
        );

        true
    }

    /// Write a peer's resolved disco state onto the peer db.
    ///
    /// The node lands carrying the **effective** key ([`EndpointDisco::key`]), which is what the
    /// disco index — and so every *send* path — resolves against, and the peer's other known key
    /// (if any) is registered as its inactive ingress key so a frame arriving under it still
    /// attributes to this peer ([`PeerDb::peer_by_known_disco_key`]).
    ///
    /// Every disco-key writer goes through here — control, a TSMP advertisement, and an
    /// active-slot switch on receive — so the two cannot drift apart on which key is which.
    fn store_disco(&mut self, node: &Node, disco: EndpointDisco) -> PeerId {
        let effective = disco.key();

        let id = if effective == node.disco_key {
            self.peer_db.upsert(node)
        } else {
            let mut node = node.clone();
            node.disco_key = effective;
            self.peer_db.upsert(&node)
        };

        self.peer_db
            .set_inactive_disco_key(id, disco.inactive_key());
        self.peer_db.set_unverified_tsmp(
            id,
            disco.tsmp_active && disco.key_from_tsmp().is_some() && !disco.tsmp_verified,
        );

        id
    }

    pub(super) fn scrub_displaced_peer_disco(&mut self, displaced_id: PeerId) {
        let Some((_, old)) = self.peer_db.get(&displaced_id) else {
            return;
        };
        let old_nk = old.node_key;
        let old_sid = old.stable_id.clone();
        let mut scrubbed = old.clone();
        scrubbed.disco_key = None;
        self.peer_db.upsert(&scrubbed);
        self.peer_db.set_inactive_disco_key(displaced_id, None);
        self.peer_db.set_unverified_tsmp(displaced_id, false);
        if self.endpoint_disco_owners.get(&old_nk) == Some(&old_sid)
            && let Some(prev) = self.endpoint_disco.remove(&old_nk)
        {
            self.endpoint_disco_owners.remove(&old_nk);
            self.track_disco_cofactors(old_nk, Some(prev), EndpointDisco::default());
        }
    }

    /// Apply the sender key of an inbound disco frame to this peer's two-slot disco state — the
    /// `ts_runtime` half of Go [`endpoint.checkAndUpdateDiscoKey`].
    ///
    /// A peer mid-rotation keeps sending disco under the key it has not yet switched away from.
    /// Upstream accepts either of the two keys it knows for the peer and, when the one received is
    /// the currently-inactive one, makes it active: receiving under a key is proof of what the peer
    /// is using, and is stronger evidence than what control last said. Without this a rotation
    /// costs the peer its direct path until control catches up or the peer re-advertises.
    ///
    /// Returns whether the active key changed, so the caller can republish — which is how the
    /// direct manager learns to invalidate the trusted path built under the old key (Go's
    /// `changedActiveDiscoLocked`, reached here through the same snapshot diff every other
    /// disco-key transition uses).
    ///
    /// The refusals, all of which leave the peer db untouched:
    ///
    /// 1. **An unknown peer**, exactly as for a TSMP advertisement.
    /// 2. **A peer with no disco key material at all** (Go: `epDisco == nil` ⇒ `false`).
    /// 3. **A key belonging to neither slot.** This is the one that carries the security value:
    ///    a peer must not be able to move itself onto a key nobody told us about, so a third key
    ///    is refused even though the frame that carried it opened correctly.
    ///
    /// [`endpoint.checkAndUpdateDiscoKey`]: https://github.com/tailscale/tailscale/blob/9ea7cba44591e0cd840c6c94d23274dd222059bf/wgengine/magicsock/endpoint.go
    fn observe_disco_key(
        &mut self,
        peer: PeerId,
        key: DiscoPublicKey,
        node_key_authenticated: bool,
    ) -> bool {
        let Some((_id, existing)) = self.peer_db.get(&peer) else {
            tracing::debug!(?peer, "disco received for an unknown peer; ignoring");
            return false;
        };
        if !self.peer_db.is_tunnel_peer_owner(peer) {
            return false;
        }

        let node = existing.clone();
        if self.endpoint_disco_owners.get(&node.node_key) != Some(&node.stable_id) {
            return false;
        }
        let Some(disco) = self.endpoint_disco.get_mut(&node.node_key) else {
            // Go's `epDisco == nil`: the peer has no key from either source, so there is nothing
            // this key could match and nothing to switch to.
            tracing::debug!(
                ?peer,
                "disco received for a peer with no known disco key; ignoring"
            );
            return false;
        };

        let prev_disco = *disco;
        let Some((active_changed, verified_changed)) =
            disco.check_and_update(key, node_key_authenticated)
        else {
            tracing::debug!(
                ?peer,
                %key,
                "refusing disco under a key that is neither of the peer's known disco keys"
            );
            return false;
        };

        if !active_changed && !verified_changed {
            return false;
        }
        let next_disco = *disco;

        if active_changed && !self.try_take_disco_switch_token(peer) {
            if let Some(d) = self.endpoint_disco.get_mut(&node.node_key) {
                *d = prev_disco;
            }
            tracing::debug!(?peer, "rate-limiting rapid observed disco-key flip");
            return false;
        }

        self.store_disco(&node, next_disco);

        tracing::info!(
            ?peer,
            stable_id = ?node.stable_id,
            %key,
            active_changed,
            verified_changed,
            "peer is sending disco under its other known key; updating disco provenance"
        );

        true
    }

    /// Upsert a control-sourced [`Node`] into the peer db, resolving its disco key against anything
    /// this peer has told us over TSMP first.
    ///
    /// Every node built from control goes through here — `Full`, `Delta { upsert }`, and a
    /// `PeersChangedPatch` — so the three cannot diverge on which of the two keys wins. This is the
    /// disco half of Go [`endpoint.updateFromNode`]: control's key is written through
    /// [`EndpointDisco::update_from_control`] **only when it differs from what control last said**
    /// (Go's `if discoKey != n.DiscoKey()` guard, which compares `keyFromControl()`, never the
    /// effective key). So a netmap that merely restates the key control already sent leaves an
    /// active TSMP key alone — which is the entire point of the advertisement, whose motivating case
    /// is a peer whose key control has not caught up with. Control genuinely changing its mind is
    /// *recorded* in control's slot, but it does not take the active slot back from a TSMP-learned
    /// key: upstream switches back only when disco is received under control's key
    /// (`endpoint.checkAndUpdateDiscoKey`). See [`EndpointDisco::update_from_control`].
    ///
    /// The node lands in the db carrying the *effective* key ([`EndpointDisco::key`]), so the disco
    /// index and every send path resolve against the key we would actually send to; the other known
    /// key is registered for ingress attribution ([`store_disco`](Self::store_disco)).
    ///
    /// [`endpoint.updateFromNode`]: https://github.com/tailscale/tailscale/blob/49e148c4a30b4f8098f69468fd27a7021d85ea02/wgengine/magicsock/endpoint.go
    fn upsert_from_control(&mut self, node: &Node, now: chrono::DateTime<chrono::Utc>) -> PeerId {
        self.upsert_from_control_inner(node, now, true)
    }

    fn upsert_from_control_inner(
        &mut self,
        node: &Node,
        now: chrono::DateTime<chrono::Utc>,
        is_wire_node: bool,
    ) -> PeerId {
        let flagged = if is_wire_node {
            self.expiry.flag_expired_peer(node, now)
        } else {
            self.expiry.flag_expired_peer_from_patch(node, now)
        };
        if let Some(flagged) = flagged.as_ref().filter(|f| f.first_transition) {
            if flagged.peer.expired {
                tracing::info!(
                    stable_id = ?flagged.peer.stable_id,
                    "peer's node key has expired; clearing its endpoints and DERP home and \
                     breaking its node key"
                );
            } else {
                tracing::info!(
                    stable_id = ?flagged.peer.stable_id,
                    "peer's node-key expiry was extended; restoring its node key"
                );
            }
        }
        let node = flagged.as_ref().map_or(node, |flagged| &flagged.peer);

        let node_key = node.node_key;
        let prev_nk_opt = self
            .peer_db
            .has(&node.stable_id)
            .and_then(|id| self.peer_db.get(&id).map(|(_, n)| n.node_key));
        if node.unsigned_peer_api_only {
            let id = self.store_disco(node, EndpointDisco::default());
            if !self
                .peer_db
                .get(&node_key)
                .is_some_and(|(_, n)| !n.expired && !n.unsigned_peer_api_only)
                && let Some(prev) = self.endpoint_disco.remove(&node_key)
            {
                self.endpoint_disco_owners.remove(&node_key);
                self.track_disco_cofactors(node_key, Some(prev), EndpointDisco::default());
            }
            if let Some(old_nk) = prev_nk_opt
                && old_nk != node_key
                && self.peer_db.has(&old_nk).is_none()
                && let Some(prev) = self.endpoint_disco.remove(&old_nk)
            {
                self.endpoint_disco_owners.remove(&old_nk);
                self.track_disco_cofactors(old_nk, Some(prev), EndpointDisco::default());
            }
            return id;
        }
        if node.expired {
            let id = self.peer_db.upsert(node);
            self.peer_db.set_inactive_disco_key(id, None);
            self.peer_db.set_unverified_tsmp(id, false);
            if !self
                .peer_db
                .get(&node_key)
                .is_some_and(|(_, n)| !n.expired && !n.unsigned_peer_api_only)
                && let Some(prev) = self.endpoint_disco.remove(&node_key)
            {
                self.endpoint_disco_owners.remove(&node_key);
                self.track_disco_cofactors(node_key, Some(prev), EndpointDisco::default());
            }
            if let Some(old_nk) = prev_nk_opt
                && old_nk != node_key
                && self.peer_db.has(&old_nk).is_none()
                && let Some(prev) = self.endpoint_disco.remove(&old_nk)
            {
                self.endpoint_disco_owners.remove(&old_nk);
                self.track_disco_cofactors(old_nk, Some(prev), EndpointDisco::default());
            }
            return id;
        }
        if !self.peer_db.would_win_node_key(node) {
            return self.store_disco(node, EndpointDisco::default());
        }
        let local_tn_owned = self.peer_db.local_tailnet().map(str::to_owned);
        let local_tn = local_tn_owned.as_deref();
        if self
            .endpoint_disco_owners
            .get(&node_key)
            .is_some_and(|sid| sid != &node.stable_id)
            && let Some(prev) = self.endpoint_disco.remove(&node_key)
        {
            self.endpoint_disco_owners.remove(&node_key);
            self.track_disco_cofactors(node_key, Some(prev), EndpointDisco::default());
        }
        let control_disco = self.disco_key_from_control_cached(node.disco_key);
        let mut from_control = control_disco.map(|(dk, _)| dk);
        if let Some((dk, cid)) = control_disco {
            // Reject/clear same-peer TSMP key sharing cofactor with a different encoding (`LOW-3.1`).
            if let Some(cur_ep) = self.endpoint_disco.get(&node_key).copied()
                && let Some(tk) = cur_ep.key_from_tsmp()
                && tk != dk
                && self.cached_disco_cofactor(&tk) == Some(cid)
            {
                let mut updated = cur_ep;
                updated.update_from_tsmp(None);
                self.endpoint_disco.insert(node_key, updated);
                self.track_disco_cofactors(node_key, Some(cur_ep), updated);
            }
            // O(1) lookup via `disco_cofactors`: live local peers preempt foreign holders;
            // otherwise live `control` or `verified_tsmp_key()` claims block `from_control`.
            let incoming_local = node.in_local_tailnet(local_tn);
            let other_owners: Vec<NodePublicKey> = self
                .disco_cofactors
                .get(&cid)
                .map(|set| set.iter().copied().filter(|&nk| nk != node_key).collect())
                .unwrap_or_default();
            let mut blocked = false;
            let mut clear_tsmp = Vec::new();
            let mut preempt_foreign = Vec::new();
            for other_nk in other_owners {
                let Some(&ep) = self.endpoint_disco.get(&other_nk) else {
                    continue;
                };
                let other_is_foreign = self.peer_db.get(&other_nk).and_then(|(oid, n)| {
                    (self.peer_db.is_tunnel_peer_owner(oid) && n.stable_id != node.stable_id)
                        .then(|| !n.in_local_tailnet(local_tn))
                });
                let ctl_match = ep
                    .key_from_control()
                    .and_then(|k| self.cached_disco_cofactor(&k))
                    == Some(cid);
                let ver_tsmp_match = ep
                    .verified_tsmp_key()
                    .and_then(|k| self.cached_disco_cofactor(&k))
                    == Some(cid);
                if let Some(other_foreign) = other_is_foreign
                    && (ctl_match || ver_tsmp_match)
                {
                    if incoming_local && other_foreign {
                        preempt_foreign.push(other_nk);
                        continue;
                    }
                    blocked = true;
                    break;
                }
                let tsmp_match = ep
                    .key_from_tsmp()
                    .and_then(|k| self.cached_disco_cofactor(&k))
                    == Some(cid);
                if tsmp_match {
                    clear_tsmp.push(other_nk);
                }
            }
            if blocked {
                tracing::warn!(
                    stable_id = ?node.stable_id,
                    %dk,
                    "ignoring control disco key already held by another live peer"
                );
                from_control = None;
            } else {
                for other_nk in preempt_foreign {
                    if let Some(prev) = self.endpoint_disco.remove(&other_nk) {
                        self.endpoint_disco_owners.remove(&other_nk);
                        self.track_disco_cofactors(other_nk, Some(prev), EndpointDisco::default());
                    }
                    let holder = self.peer_db.get(&other_nk).map(|(_, h)| h.clone());
                    if let Some(holder) = holder {
                        self.store_disco(&holder, EndpointDisco::default());
                    }
                }
                for other_nk in clear_tsmp {
                    let Some(prev) = self.endpoint_disco.get(&other_nk).copied() else {
                        continue;
                    };
                    let mut updated = prev;
                    updated.update_from_tsmp(None);
                    if updated.is_empty() {
                        self.endpoint_disco.remove(&other_nk);
                        self.endpoint_disco_owners.remove(&other_nk);
                    } else {
                        self.endpoint_disco.insert(other_nk, updated);
                    }
                    self.track_disco_cofactors(other_nk, Some(prev), updated);
                    let holder = self.peer_db.get(&other_nk).map(|(_, h)| h.clone());
                    if let Some(holder) = holder {
                        self.store_disco(&holder, updated);
                    }
                }
            }
        }

        let prev_disco = self.endpoint_disco.get(&node_key).copied();
        let disco = self.endpoint_disco.entry(node_key).or_default();
        if disco.key_from_control() != from_control {
            disco.update_from_control(from_control);
        }
        let disco = *disco;

        if disco.is_empty() {
            self.endpoint_disco.remove(&node_key);
            self.endpoint_disco_owners.remove(&node_key);
        } else {
            self.endpoint_disco_owners
                .insert(node_key, node.stable_id.clone());
        }
        self.track_disco_cofactors(node_key, prev_disco, disco);

        self.store_disco(node, disco)
    }

    /// The disco key control last gave us for `(node_key, stable_id)` — Go `endpointDisco.keyFromControl()`.
    fn control_disco_key(
        &self,
        node_key: &NodePublicKey,
        stable_id: &ts_control::StableNodeId,
    ) -> Option<DiscoPublicKey> {
        if self.endpoint_disco_owners.get(node_key) != Some(stable_id) {
            return None;
        }
        self.endpoint_disco
            .get(node_key)
            .and_then(EndpointDisco::key_from_control)
    }

    /// Drop [`EndpointDisco`] state for node keys the peer db no longer holds.
    ///
    /// Go gets this for free: the two keys live on the magicsock `endpoint`, which the peer map keys
    /// by node key and deletes when the peer leaves the netmap — and a peer that rotates its node
    /// key gets a brand-new endpoint, so a TSMP-learned key is not carried across a rotation. Here
    /// the state is a side table, so every control update prunes it to get the same lifetime.
    fn prune_endpoint_disco(&mut self) {
        let peers = &self.peer_db;
        self.expiry
            .retain_peers(|stable_id| peers.has(stable_id).is_some());
        self.tsmp_disco_rates
            .retain(|peer_id, _| peers.get(peer_id).is_some());
        if self.endpoint_disco.is_empty() {
            return;
        }

        let owners = &self.endpoint_disco_owners;
        let before_len = self.endpoint_disco.len();
        self.endpoint_disco.retain(|node_key, _| {
            peers.get(node_key).is_some_and(|(id, n)| {
                peers.is_tunnel_peer_owner(id) && owners.get(node_key) == Some(&n.stable_id)
            })
        });
        if self.endpoint_disco.len() != before_len {
            self.endpoint_disco_owners
                .retain(|node_key, _| self.endpoint_disco.contains_key(node_key));
            self.rebuild_disco_cofactors();
        }
    }

    fn displaced_foreign_nk_owner(&self, incoming: &Node) -> Option<PeerId> {
        if incoming.expired || incoming.unsigned_peer_api_only {
            return None;
        }
        self.peer_db
            .get(&incoming.node_key)
            .or_else(|| {
                self.peer_db
                    .cached_node_key_cofactor(&incoming.node_key)
                    .and_then(|cid| self.peer_db.cofactor_owner(&cid))
                    .and_then(|oid| self.peer_db.get(&oid))
            })
            .filter(|(_, owner)| owner.stable_id != incoming.stable_id)
            .map(|(id, _)| id)
    }

    /// Apply a single [`PeerUpdate`](ts_control::PeerUpdate) to the peer db.
    ///
    /// `now` is the local wall clock the expiry pass in
    /// [`upsert_from_control`](Self::upsert_from_control) judges against (after correction for
    /// control's clock); it is threaded in rather than read per peer so one netmap is evaluated at
    /// one instant.
    ///
    /// Returns `(upserts, deletions)` — the [`PeerId`]s touched — for downstream bookkeeping.
    fn apply_peer_update(
        &mut self,
        peer_update: &ts_control::PeerUpdate,
        now: chrono::DateTime<chrono::Utc>,
    ) -> (HashSet<PeerId>, HashSet<PeerId>) {
        let mut upserts = HashSet::default();
        let mut deletions = HashSet::default();

        const MAX_TRACKED_PEERS: usize = 32_768;
        match peer_update {
            ts_control::PeerUpdate::Full(new_nodes) => {
                tracing::trace!("full peer update");

                // Always process live local-tailnet signed peers before foreign/expired/unsigned
                // peers so disco/node-key priority never depends on wire order (`RT3 Finding 1`).
                let local_tn_owned = self.peer_db.local_tailnet().map(str::to_owned);
                let local_tn = local_tn_owned.as_deref();
                let mut ordered: Vec<&Node> = new_nodes.iter().collect();
                let eff_cn = self.expiry.usable_control_now(now);
                ordered.sort_by_cached_key(|n| {
                    let tier = if n.unsigned_peer_api_only {
                        2u8
                    } else if self
                        .expiry
                        .is_effectively_expired_with_control_now(n, eff_cn)
                    {
                        1u8
                    } else {
                        0u8
                    };
                    (tier, !n.in_local_tailnet(local_tn), n.stable_id.0.as_str())
                });
                if ordered.len() > MAX_TRACKED_PEERS {
                    tracing::warn!(
                        count = ordered.len(),
                        cap = MAX_TRACKED_PEERS,
                        "truncating full peer snapshot to global peer cap prioritizing live signed peers"
                    );
                    ordered.truncate(MAX_TRACKED_PEERS);
                }

                let mut retained_ids = HashSet::with_capacity(ordered.len());
                for node in &ordered {
                    retained_ids.insert(&node.stable_id);
                }
                upserts.reserve(ordered.len());

                self.peer_db.retain(|id, peer| {
                    let retain = retained_ids.contains(&peer.stable_id);

                    if !retain {
                        deletions.insert(id);
                    }

                    retain
                });
                let peers_ref = &self.peer_db;
                self.expiry
                    .retain_peers(|stable_id| peers_ref.has(stable_id).is_some());

                for node in ordered {
                    let displaced = self.displaced_foreign_nk_owner(node);
                    let peer_id = self.upsert_from_control(node, now);
                    upserts.insert(peer_id);
                    if let Some(prev_id) = displaced
                        && prev_id != peer_id
                        && !self.peer_db.is_node_owner(prev_id)
                    {
                        self.scrub_displaced_peer_disco(prev_id);
                        upserts.insert(prev_id);
                    }
                    if !self.peer_db.is_node_owner(peer_id) {
                        self.scrub_displaced_peer_disco(peer_id);
                    }
                }
            }

            ts_control::PeerUpdate::Delta { remove, upsert } => {
                tracing::trace!("delta peer update");

                // Match Go `controlclient` (`PeersRemoved` before `PeersChanged`) so a delta that
                // removes an old node by `NodeId` and upserts a successor reusing that `NodeId`
                // deletes the departing peer before inserting the successor (`[C-03]`).
                for peer in remove {
                    let Some((id, _node)) = self.peer_db.remove(peer) else {
                        tracing::debug!(
                            control_node_id = peer,
                            "removed peer was unknown; ignoring"
                        );
                        continue;
                    };

                    deletions.insert(id);
                }
                let peers_ref = &self.peer_db;
                self.expiry
                    .retain_peers(|stable_id| peers_ref.has(stable_id).is_some());

                let local_tn = self.peer_db.local_tailnet().map(str::to_owned);
                let local_tn_ref = local_tn.as_deref();
                let eff_cn = self.expiry.usable_control_now(now);
                let mut victim_stacks: Option<(Vec<PeerId>, Vec<PeerId>)> = None;
                for peer in upsert {
                    if self.peer_db.has(&peer.stable_id).is_none()
                        && self.peer_db.peers().len() >= MAX_TRACKED_PEERS
                    {
                        let incoming_live = !peer.unsigned_peer_api_only
                            && !self
                                .expiry
                                .is_effectively_expired_with_control_now(peer, eff_cn);
                        let incoming_local = peer.in_local_tailnet(local_tn_ref);
                        let evict_id = if incoming_live {
                            let (expired_or_unsigned_victims, foreign_live_victims) = victim_stacks
                                .get_or_insert_with(|| {
                                    let mut exp_u: Vec<(PeerId, u8, bool, &str)> = Vec::new();
                                    let mut for_l: Vec<(PeerId, &str)> = Vec::new();
                                    for (&id, n) in self.peer_db.peers() {
                                        if n.unsigned_peer_api_only
                                            || self
                                                .expiry
                                                .is_effectively_expired_with_control_now(n, eff_cn)
                                        {
                                            exp_u.push((
                                                id,
                                                u8::from(n.unsigned_peer_api_only),
                                                !n.in_local_tailnet(local_tn_ref),
                                                n.stable_id.0.as_str(),
                                            ));
                                        } else if !n.in_local_tailnet(local_tn_ref) {
                                            for_l.push((id, n.stable_id.0.as_str()));
                                        }
                                    }
                                    exp_u.sort_unstable_by_key(|&(_, u, f, s)| (u, f, s));
                                    for_l.sort_unstable_by_key(|&(_, s)| s);
                                    (
                                        exp_u.into_iter().map(|(id, _, _, _)| id).collect(),
                                        for_l.into_iter().map(|(id, _)| id).collect(),
                                    )
                                });
                            let mut picked = None;
                            while let Some(cand) = expired_or_unsigned_victims.pop() {
                                if self.peer_db.get(&cand).is_some_and(|(_, n)| {
                                    n.unsigned_peer_api_only
                                        || self
                                            .expiry
                                            .is_effectively_expired_with_control_now(n, eff_cn)
                                }) {
                                    picked = Some(cand);
                                    break;
                                }
                            }
                            if picked.is_none() && incoming_local {
                                while let Some(cand) = foreign_live_victims.pop() {
                                    if self
                                        .peer_db
                                        .get(&cand)
                                        .is_some_and(|(_, n)| !n.in_local_tailnet(local_tn_ref))
                                    {
                                        picked = Some(cand);
                                        break;
                                    }
                                }
                            }
                            picked
                        } else {
                            None
                        };
                        if let Some(eid) = evict_id {
                            if let Some((_, rnode)) = self.peer_db.remove(&eid) {
                                self.expiry.remove_peer(&rnode.stable_id);
                                if self.peer_db.has(&rnode.node_key).is_none()
                                    && let Some(prev) = self.endpoint_disco.remove(&rnode.node_key)
                                {
                                    self.endpoint_disco_owners.remove(&rnode.node_key);
                                    self.track_disco_cofactors(
                                        rnode.node_key,
                                        Some(prev),
                                        EndpointDisco::default(),
                                    );
                                }
                            }
                            upserts.remove(&eid);
                            deletions.insert(eid);
                        } else {
                            tracing::warn!(
                                stable_id = ?peer.stable_id,
                                "ignoring delta peer upsert beyond global peer cap ({MAX_TRACKED_PEERS})"
                            );
                            continue;
                        }
                    }
                    let displaced = self.displaced_foreign_nk_owner(peer);
                    let id = self.upsert_from_control(peer, now);
                    upserts.insert(id);
                    if let Some((exp_u, for_l)) = victim_stacks.as_mut()
                        && let Some((_, stored)) = self.peer_db.get(&id)
                    {
                        if stored.unsigned_peer_api_only
                            || self
                                .expiry
                                .is_effectively_expired_with_control_now(stored, eff_cn)
                        {
                            exp_u.push(id);
                        } else if !stored.in_local_tailnet(local_tn_ref) {
                            for_l.push(id);
                        }
                    }
                    if let Some(prev_id) = displaced
                        && prev_id != id
                        && !self.peer_db.is_node_owner(prev_id)
                    {
                        self.scrub_displaced_peer_disco(prev_id);
                        upserts.insert(prev_id);
                    }
                    if !self.peer_db.is_node_owner(id) {
                        self.scrub_displaced_peer_disco(id);
                    }
                }
            }
        }

        self.prune_endpoint_disco();

        (upserts, deletions)
    }

    fn silent_disco(&self) -> bool {
        self.self_node.as_ref().is_some_and(Node::silent_disco)
    }

    #[cfg(test)]
    fn for_test(env: Env) -> Self {
        let (peer_watch, _) = watch::channel(Vec::new());
        let self_disco_pub = env.keys.disco_keys.public;
        let self_disco_cofactor = ts_keys::x25519_cofactor_id(&self_disco_pub.to_bytes());
        Self {
            peer_db: PeerDb::default(),
            seen_state_update: false,
            seen_live_peer_snapshot: false,
            has_live_peers: true,
            pending_requests: Vec::new(),
            peer_watch,
            user_profiles: HashMap::new(),
            endpoint_disco: HashMap::new(),
            endpoint_disco_owners: HashMap::new(),
            self_disco_pub,
            self_disco_cofactor,
            disco_cofactors: HashMap::new(),
            disco_cofactor_cache: HashMap::new(),
            tsmp_disco_rates: HashMap::new(),
            expiry: ExpiryManager::new(),
            self_node: None,
            expiry_timer: None,
            env,
        }
    }

    fn queue_pending(&mut self, pending: Pending) {
        if self.pending_requests.len() >= MAX_PENDING_REQUESTS {
            tracing::warn!(
                limit = MAX_PENDING_REQUESTS,
                "pending request queue full; rejecting request"
            );
            match pending {
                Pending::PeerByName(_, reply) | Pending::TailnetIp(_, reply) => {
                    reply.send(None);
                }
                Pending::AcceptedRoute(_, reply) => reply.send(Vec::new()),
                Pending::Status(reply) => reply.send(Vec::new()),
                Pending::WhoIs(_, reply) => reply.send(None),
            }
            return;
        }
        self.pending_requests.push(pending);
    }

    fn service_pending_requests(&mut self) {
        if self.seen_state_update {
            return;
        }

        self.seen_state_update = true;

        if !self.pending_requests.is_empty() {
            tracing::debug!(
                n_pending = self.pending_requests.len(),
                "state update received, servicing pending requests"
            );
        }

        for req in core::mem::take(&mut self.pending_requests) {
            match req {
                Pending::PeerByName(PeerByName { name }, reply) => {
                    reply.send(self.peer_by_name_opt(&name).cloned());
                }
                Pending::TailnetIp(PeerByTailnetIp { ip }, reply) => {
                    reply.send(self.peer_by_tailnet_ip_opt(ip).cloned());
                }
                Pending::AcceptedRoute(PeerByAcceptedRoute { ip }, reply) => {
                    reply.send(
                        self.peer_db
                            .get_route(ip.into())
                            .filter(|(id, node)| {
                                !node.expired
                                    && !node.unsigned_peer_api_only
                                    && self.peer_db.is_tunnel_peer_owner(*id)
                            })
                            .map(|(_id, node)| node.clone())
                            .collect(),
                    );
                }
                Pending::Status(reply) => {
                    reply.send(self.status_peers_with_ids());
                }
                Pending::WhoIs(Whois { addr }, reply) => {
                    reply.send(self.whois_opt(addr));
                }
            }
        }
    }
}

mod patches;

#[cfg(test)]
pub(crate) mod tests;
