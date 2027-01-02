use std::{
    collections::HashMap,
    fmt::{Debug, Formatter},
    hash::Hash,
    net::IpAddr,
    sync::Arc,
};

use ts_bart::{RouteModification, RoutingTable, RoutingTableExt};
use ts_control::{Node, StableNodeId};
use ts_keys::{DiscoPublicKey, NodePublicKey};
use ts_transport::PeerId;

mod private {
    use super::*;

    pub trait Sealed {}

    impl Sealed for PeerId {}
    impl Sealed for NodePublicKey {}
    impl Sealed for DiscoPublicKey {}
    impl Sealed for StableNodeId {}
    impl Sealed for ts_control::NodeId {}
    impl Sealed for PeerName {}
    impl Sealed for &str {}
    impl Sealed for IpAddr {}
    impl Sealed for ipnet::IpNet {}
}

/// Which of a peer's two known disco keys an inbound frame resolved through.
///
/// The two outcomes Go's [`endpoint.checkAndUpdateDiscoKey`] accepts (a third key is refused, which
/// is the whole point of the check).
///
/// [`endpoint.checkAndUpdateDiscoKey`]: https://github.com/tailscale/tailscale/blob/9ea7cba44591e0cd840c6c94d23274dd222059bf/wgengine/magicsock/endpoint.go
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoKeyMatch {
    /// The key we would send disco to — the node's [`Node::disco_key`], Go `endpointDisco.key()`.
    Active,
    /// The peer's *other* known key. Go compare-and-swaps `tsmpActive` here so that key becomes the
    /// active one: receiving under it is proof of what the peer is actually using.
    Inactive,
}

/// A [`Node`] field indexed by [`PeerDb`].
pub trait IndexedField: Debug + private::Sealed {
    /// Look up the peer id that has this field.
    fn lookup(&self, db: &PeerDb) -> Option<PeerId>;
}

type Index<T> = HashMap<T, PeerId>;
type PeerName = String;

/// Canonicalize a DNS name as a key for [`IndexState::name_idx`].
///
/// DNS names are case-insensitive, and an fqdn may be presented with or without the root
/// (trailing) dot. We store and look names up in a single canonical form — lowercased, with a
/// single trailing dot stripped — so lookups match regardless of the caller's casing or trailing
/// dot. This mirrors tsnet's `canonMapKey` (`net/tsdial/dnsmap.go`) for MagicDNS-name parity.
fn canon_name(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

/// A database that stores a map of peers by [`PeerId`] and multiple indices.
///
/// Assumes that _all indexed fields_ are unique per-node, with a few notable exceptions:
///
/// - Hostname may be duplicated, though the fqdn (including the tailnet component) may not
///   be.
/// - Accepted routes may overlap.
#[derive(Default, Clone)]
pub struct PeerDb {
    peers: HashMap<PeerId, Arc<Node>>,
    index_state: IndexState,
    next_id: u32,
    /// Normalized tailnet domain of `self_node`, scoping bare-hostname indexing so external
    /// shared-in peers cannot hijack short-name lookups.
    local_tailnet: Option<String>,
    /// Memoized `compute_vip_owners_uncached` map invalidated on every mutating DB operation (`Dual 3A H-2`).
    vip_owners_cache: std::sync::OnceLock<HashMap<IpAddr, PeerId>>,
}

impl Debug for PeerDb {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        self.peers.fmt(f)
    }
}

#[derive(Default, Clone)]
struct IndexState {
    /// Index on the node's [`NodePublicKey`].
    nk_idx: Index<NodePublicKey>,
    /// Index on the canonical contributory X25519 cofactor ID of `node_key`.
    nk_cofactor_idx: HashMap<[u8; 32], PeerId>,
    /// Cached cofactor ID for every `node_key` that owns an `nk_idx` / `nk_cofactor_idx` entry.
    ///
    /// The dataplane checks [`PeerDb::is_tunnel_peer_owner`] on the per-packet/batch hot path;
    /// deriving the cofactor with X25519 there costs a scalar multiplication every time.
    nk_cofactor_by_key: HashMap<NodePublicKey, [u8; 32]>,
    /// Index on the [`DiscoPublicKey`], assuming it's known.
    ///
    /// This carries the peer's **effective** (active) key only — the one we would send disco to.
    /// The peer's other known key, if it has one, lives in
    /// [`inactive_disco_idx`](Self::inactive_disco_idx).
    disco_idx: Index<DiscoPublicKey>,
    /// Index on the peer's known-but-**inactive** disco key — the other slot of Go's
    /// `endpointDisco` (`wgengine/magicsock/endpoint.go`), the one we are not currently sending to.
    ///
    /// Ingress attribution only. A peer mid-rotation keeps sending disco under the key it has not
    /// yet switched away from, so a frame arriving under this key still has to resolve to the peer
    /// ([`peer_by_known_disco_key`](PeerDb::peer_by_known_disco_key)); the send path never reads it.
    /// Maintained out of band by the peer tracker ([`PeerDb::set_inactive_disco_key`]), because a
    /// control [`Node`] carries only one disco key.
    inactive_disco_idx: Index<DiscoPublicKey>,
    /// Reverse of [`inactive_disco_idx`](Self::inactive_disco_idx), so the entry can be retracted
    /// when the peer's inactive key changes or the peer leaves the db.
    inactive_disco: HashMap<PeerId, DiscoPublicKey>,
    /// Index on the peer [`StableNodeId`].
    stableid_idx: Index<StableNodeId>,
    /// Index for the [`ts_control::NodeId`].
    ///
    /// This is a numeric ID assigned by control which could overlap across different
    /// control regions (by contrast to [`StableNodeId`], which should not). We need this
    /// field because control indicates node patches and deletions by this id rather than
    /// the stable id.
    control_idx: Index<ts_control::NodeId>,
    /// Index on the peer name and FQDN.
    name_idx: Index<PeerName>,
    /// Index on the node's tailnet IPv4 and IPv6.
    ip_idx: ts_bart::Table<PeerId>,
    /// Peers whose active TSMP-learned disco key has not yet been proven by node-key-authenticated
    /// inbound disco traffic (`verify_binding` triggers `DiscoKeyObserved` on these peers).
    unverified_tsmp: std::collections::HashSet<PeerId>,
    /// Index on the node's accepted routes.
    ///
    /// These may overlap between nodes, hence this stores a vec of matching node ids for
    /// each route.
    route_idx: ts_bart::Table<smallvec::SmallVec<[PeerId; 2]>>,
}

impl PeerDb {
    /// Normalized tailnet domain of the local node, if known.
    pub fn local_tailnet(&self) -> Option<&str> {
        self.local_tailnet.as_deref()
    }

    /// Cached deterministic `service_vips` owner map for `self.local_tailnet` (`Dual 3A H-2`).
    pub(crate) fn vip_owners(&self) -> &HashMap<IpAddr, PeerId> {
        self.vip_owners_cache.get_or_init(|| {
            crate::route_updater::compute_vip_owners_uncached(self, self.local_tailnet.as_deref())
        })
    }

    /// Update the local node's tailnet domain, rebuilding unique indices when it changes so local
    /// tailnet peers reclaim priority across control, node-key, disco, name, and IP indices.
    pub fn set_local_tailnet(&mut self, tailnet: Option<String>) -> bool {
        let norm = tailnet.map(|t| canon_name(&t)).filter(|t| !t.is_empty());
        if self.local_tailnet == norm {
            return false;
        }
        self.local_tailnet = norm;
        self.rebuild_unique_indices();
        true
    }

    fn bare_hostname_allowed(local_tailnet: Option<&str>, node: &Node) -> bool {
        !node.hostname.contains('.') && node.in_local_tailnet(local_tailnet)
    }

    /// Return the canonical contributory X25519 cofactor ID for `key`, hitting the `O(1)`
    /// `nk_cofactor_by_key` cache whenever `key` already owns an index slot and falling back to
    /// scalar multiplication otherwise.
    pub fn cached_node_key_cofactor(&self, key: &NodePublicKey) -> Option<[u8; 32]> {
        if let Some(&cid) = self.index_state.nk_cofactor_by_key.get(key) {
            return Some(cid);
        }
        let kb = key.to_bytes();
        ts_keys::is_canonical_x25519_public(&kb)
            .then(|| ts_keys::x25519_cofactor_id(&kb))
            .flatten()
    }

    fn node_cofactor(node: &Node) -> Option<[u8; 32]> {
        let kb = node.node_key.to_bytes();
        ts_keys::is_canonical_x25519_public(&kb)
            .then(|| ts_keys::x25519_cofactor_id(&kb))
            .flatten()
    }

    fn secondary_host_prefixes(node: &Node) -> Vec<ipnet::IpNet> {
        let primary_v4: ipnet::IpNet = node.tailnet_address.ipv4.into();
        let primary_v6: ipnet::IpNet = node.tailnet_address.ipv6.into();
        let mut out = Vec::new();
        for &p in &node.addresses {
            let valid = match p {
                ipnet::IpNet::V4(v4) => ts_control::is_valid_self_v4_prefix(v4) && p != primary_v4,
                ipnet::IpNet::V6(v6) => ts_control::is_valid_self_v6_prefix(v6) && p != primary_v6,
            };
            if valid && !out.contains(&p) {
                out.push(p);
            }
        }
        out
    }

    /// Returns `true` iff `id` is the canonical owner of its canonical contributory X25519
    /// `node_key` and cofactor ID (never returns `true` for low-order / non-canonical keys).
    pub fn is_node_owner(&self, id: PeerId) -> bool {
        let Some(node) = self.peers.get(&id) else {
            return false;
        };
        if node.unsigned_peer_api_only {
            return false;
        }
        let kb = node.node_key.to_bytes();
        ts_keys::is_canonical_x25519_public(&kb)
            && self.index_state.nk_idx.get(&node.node_key) == Some(&id)
            && self
                .index_state
                .nk_cofactor_by_key
                .get(&node.node_key)
                .is_some_and(|cid| self.index_state.nk_cofactor_idx.get(cid) == Some(&id))
    }

    /// Returns `true` iff `id` is eligible for WireGuard / MagicSock / route admission: signed,
    /// non-expired, canonical contributory X25519 key, and owning both `nk_idx` and `nk_cofactor_idx`.
    pub fn is_tunnel_peer_owner(&self, id: PeerId) -> bool {
        let Some(node) = self.peers.get(&id) else {
            return false;
        };
        let kb = node.node_key.to_bytes();
        !node.expired
            && !node.unsigned_peer_api_only
            && ts_keys::is_canonical_x25519_public(&kb)
            && self.index_state.nk_idx.get(&node.node_key) == Some(&id)
            && self
                .index_state
                .nk_cofactor_by_key
                .get(&node.node_key)
                .is_some_and(|cid| self.index_state.nk_cofactor_idx.get(cid) == Some(&id))
    }

    /// Return the owning `PeerId` for a canonical contributory X25519 node-key cofactor ID.
    pub fn cofactor_owner(&self, cid: &[u8; 32]) -> Option<PeerId> {
        self.index_state.nk_cofactor_idx.get(cid).copied()
    }

    /// Return whether `incoming` would win canonical ownership of its canonical contributory
    /// X25519 `node_key` and cofactor ID under `upsert` / `rebuild_unique_indices` priority rules.
    pub fn would_win_node_key(&self, incoming: &Node) -> bool {
        if incoming.unsigned_peer_api_only {
            return false;
        }
        let Some(cid) = self.cached_node_key_cofactor(&incoming.node_key) else {
            return false;
        };
        let incoming_id = self
            .index_state
            .stableid_idx
            .get(&incoming.stable_id)
            .copied();
        let peer_tier = |n: &Node| -> u8 {
            if n.unsigned_peer_api_only {
                0
            } else if n.expired {
                1
            } else {
                2
            }
        };
        let local_tn = self.local_tailnet.as_deref();
        let beats = |existing: Option<PeerId>| -> bool {
            let Some(owner) = existing else {
                return true;
            };
            if incoming_id == Some(owner) {
                let in_rank = (
                    peer_tier(incoming),
                    incoming.in_local_tailnet(local_tn),
                    core::cmp::Reverse(incoming.stable_id.0.as_str()),
                );
                if self.is_node_owner(owner)
                    && let Some(cur) = self.peers.get(&owner)
                    && cur.node_key == incoming.node_key
                {
                    let cur_rank = (
                        peer_tier(cur),
                        cur.in_local_tailnet(local_tn),
                        core::cmp::Reverse(cur.stable_id.0.as_str()),
                    );
                    if in_rank >= cur_rank {
                        return true;
                    }
                }
                let displaced = self.peers.iter().any(|(&sid, sn)| {
                    Some(sid) != incoming_id
                        && !sn.unsigned_peer_api_only
                        && (sn.node_key == incoming.node_key
                            || self.cached_node_key_cofactor(&sn.node_key) == Some(cid))
                        && (
                            peer_tier(sn),
                            sn.in_local_tailnet(local_tn),
                            core::cmp::Reverse(sn.stable_id.0.as_str()),
                        ) > in_rank
                });
                return !displaced;
            }
            if !self.is_node_owner(owner) {
                return true;
            }
            let Some(owner_node) = self.peers.get(&owner) else {
                return true;
            };
            let t_in = peer_tier(incoming);
            let t_own = peer_tier(owner_node);
            if t_in != t_own {
                return t_in > t_own;
            }
            (
                !incoming.in_local_tailnet(local_tn),
                incoming.stable_id.0.as_str(),
            ) < (
                !owner_node.in_local_tailnet(local_tn),
                owner_node.stable_id.0.as_str(),
            )
        };
        beats(self.index_state.nk_idx.get(&incoming.node_key).copied())
            && beats(self.index_state.nk_cofactor_idx.get(&cid).copied())
    }

    fn rebuild_unique_indices(&mut self) {
        self.vip_owners_cache.take();
        let is_live = |n: &Node| !n.expired && !n.unsigned_peer_api_only;
        let peer_tier = |n: &Node| -> u8 {
            if n.unsigned_peer_api_only {
                0
            } else if n.expired {
                1
            } else {
                2
            }
        };
        self.index_state.control_idx.clear();
        self.index_state.nk_idx.clear();
        self.index_state.nk_cofactor_idx.clear();
        let prev_cofactors = core::mem::take(&mut self.index_state.nk_cofactor_by_key);
        self.index_state.disco_idx.clear();
        self.index_state.name_idx.clear();
        self.index_state.ip_idx = ts_bart::Table::default();
        self.index_state.route_idx = ts_bart::Table::default();
        let mut ordered: Vec<(PeerId, &Node)> =
            self.peers.iter().map(|(&id, n)| (id, n.as_ref())).collect();
        ordered.sort_by(|a, b| {
            let ta = if a.1.unsigned_peer_api_only {
                2
            } else if a.1.expired {
                1
            } else {
                0
            };
            let tb = if b.1.unsigned_peer_api_only {
                2
            } else if b.1.expired {
                1
            } else {
                0
            };
            (
                ta,
                !a.1.in_local_tailnet(self.local_tailnet.as_deref()),
                a.1.stable_id.0.as_str(),
            )
                .cmp(&(
                    tb,
                    !b.1.in_local_tailnet(self.local_tailnet.as_deref()),
                    b.1.stable_id.0.as_str(),
                ))
        });
        for (id, node) in ordered {
            if node.unsigned_peer_api_only {
                continue;
            }
            let kb = node.node_key.to_bytes();
            if !ts_keys::is_canonical_x25519_public(&kb) {
                continue;
            }
            let Some(cid) = prev_cofactors
                .get(&node.node_key)
                .copied()
                .or_else(|| ts_keys::x25519_cofactor_id(&kb))
            else {
                continue;
            };
            if self.index_state.nk_idx.contains_key(&node.node_key)
                || self.index_state.nk_cofactor_idx.contains_key(&cid)
            {
                continue;
            }
            self.index_state.nk_idx.insert(node.node_key, id);
            self.index_state.nk_cofactor_idx.insert(cid, id);
            self.index_state
                .nk_cofactor_by_key
                .insert(node.node_key, cid);
            if !node.expired {
                for &route in &node.accepted_routes {
                    self.index_state.route_idx.modify(route, |val| {
                        if let Some(val) = val {
                            if !val.contains(&id) {
                                val.push(id);
                            }
                            return RouteModification::Noop;
                        }
                        RouteModification::Insert(smallvec::smallvec![id])
                    });
                }
            }
            if let Some(dk) = node.disco_key
                && (is_live(node)
                    || !self
                        .index_state
                        .inactive_disco_idx
                        .get(&dk)
                        .and_then(|oid| self.peers.get(oid))
                        .is_some_and(|n| is_live(n)))
            {
                self.index_state.disco_idx.entry(dk).or_insert(id);
            }
            if Self::bare_hostname_allowed(self.local_tailnet.as_deref(), node) {
                let host_key = canon_name(&node.hostname);
                self.index_state.name_idx.entry(host_key).or_insert(id);
            }
            if let Some(fqdn) = node.fqdn_opt(false) {
                let fqdn_key = canon_name(&fqdn);
                self.index_state.name_idx.entry(fqdn_key).or_insert(id);
            }
            if ts_control::is_valid_self_v4_prefix(node.tailnet_address.ipv4) {
                let v4_net: ipnet::IpNet = node.tailnet_address.ipv4.into();
                if self
                    .index_state
                    .ip_idx
                    .lookup_prefix_exact(v4_net)
                    .is_none()
                {
                    self.index_state.ip_idx.insert(v4_net, id);
                }
            }
            if ts_control::is_valid_self_v6_prefix(node.tailnet_address.ipv6) {
                let v6_net: ipnet::IpNet = node.tailnet_address.ipv6.into();
                if self
                    .index_state
                    .ip_idx
                    .lookup_prefix_exact(v6_net)
                    .is_none()
                {
                    self.index_state.ip_idx.insert(v6_net, id);
                }
            }
            for sec_net in Self::secondary_host_prefixes(node) {
                if self
                    .index_state
                    .ip_idx
                    .lookup_prefix_exact(sec_net)
                    .is_none()
                {
                    self.index_state.ip_idx.insert(sec_net, id);
                }
            }
        }
        let local_tn = self.local_tailnet.as_deref();
        let rank = |id: PeerId, n: &Node| {
            (
                self.is_node_owner(id),
                peer_tier(n),
                n.in_local_tailnet(local_tn),
                core::cmp::Reverse(n.stable_id.0.clone()),
            )
        };
        let mut control_owners: HashMap<ts_control::NodeId, PeerId> = HashMap::new();
        for (&id, node) in &self.peers {
            let replaces = control_owners.get(&node.id).copied().is_none_or(|current| {
                self.peers
                    .get(&current)
                    .is_none_or(|current_node| rank(id, node) > rank(current, current_node))
            });
            if replaces {
                control_owners.insert(node.id, id);
            }
        }
        self.index_state.control_idx = control_owners;
    }

    /// Upsert a node into the peer db.
    ///
    /// The [`StableNodeId`] is used as the primary key to identify the node.
    pub fn upsert(&mut self, new: &Node) -> PeerId {
        let id = self
            .index_state
            .stableid_idx
            .get(&new.stable_id)
            .copied()
            .unwrap_or_else(|| {
                let id = self.next_id;
                self.next_id += 1;

                PeerId(id)
            });

        let old = self.peers.get(&id).map(Arc::as_ref);

        // no update: same node
        if old.is_some_and(|x| x == new) {
            return id;
        }
        self.vip_owners_cache.take();

        let is_live = |n: &Node| !n.expired && !n.unsigned_peer_api_only;
        let peer_tier = |n: &Node| -> u8 {
            if n.unsigned_peer_api_only {
                0
            } else if n.expired {
                1
            } else {
                2
            }
        };
        let local_tn = self.local_tailnet.as_deref();
        let can_claim_unique =
            |existing: Option<PeerId>, peers: &HashMap<PeerId, Arc<Node>>, incoming: &Node| -> bool {
                let Some(owner) = existing else {
                    return true;
                };
                if owner == id {
                    return true;
                }
                let Some(owner_node) = peers.get(&owner) else {
                    return true;
                };
                let t_in = peer_tier(incoming);
                let t_own = peer_tier(owner_node);
                if t_in != t_own {
                    return t_in > t_own;
                }
                (
                    !incoming.in_local_tailnet(local_tn),
                    incoming.stable_id.0.as_str(),
                ) < (
                    !owner_node.in_local_tailnet(local_tn),
                    owner_node.stable_id.0.as_str(),
                )
            };

        maybe_update_idx(
            new,
            old,
            |x| &x.stable_id,
            &mut self.index_state.stableid_idx,
            id,
        );

        // `control_idx` tracks control node IDs for patch/delete routing; ownership is decided
        // after `won_nk` so signed canonical owners always rank ahead of non-canonical or duplicate
        // shadow records (`[H-09]`).
        if let Some(old_node) = old
            && old_node.id != new.id
        {
            delete_if_owned(&mut self.index_state.control_idx, &old_node.id, id);
        }

        // `unsigned_peer_api_only` peers are excluded completely from `nk_idx`, `disco_idx`,
        // `name_idx`, `ip_idx`, and `route_idx`; `expired` peers never overwrite live signed peers
        // in shared indices (`[H-09]`). Enforce symmetric `won_nk` ownership with
        // `rebuild_unique_indices` and retract displaced losers.
        let old_cid = old.and_then(|o| self.cached_node_key_cofactor(&o.node_key));
        let old_owned_nk = old.is_some_and(|o| {
            self.index_state.nk_idx.get(&o.node_key) == Some(&id)
                && old_cid.is_some_and(|c| self.index_state.nk_cofactor_idx.get(&c) == Some(&id))
        });
        if let Some(old_node) = old
            && (new.unsigned_peer_api_only || old_node.node_key != new.node_key)
        {
            delete_if_owned(&mut self.index_state.nk_idx, &old_node.node_key, id);
            if !self.index_state.nk_idx.contains_key(&old_node.node_key) {
                self.index_state
                    .nk_cofactor_by_key
                    .remove(&old_node.node_key);
            }
            if let Some(old_cid) = old_cid {
                delete_if_owned(&mut self.index_state.nk_cofactor_idx, &old_cid, id);
            }
        }
        let mut displaced_nk_owners: Vec<PeerId> = Vec::new();
        let new_cof = self.cached_node_key_cofactor(&new.node_key);
        let new_canonical =
            new_cof.is_some() || ts_keys::is_canonical_x25519_public(&new.node_key.to_bytes());
        if !new.unsigned_peer_api_only
            && let Some(new_cid) = new_cof
        {
            let prev_nk_owner = self.index_state.nk_idx.get(&new.node_key).copied();
            let prev_cof_owner = self.index_state.nk_cofactor_idx.get(&new_cid).copied();
            let nk_claimable = prev_nk_owner.is_some_and(|p| !self.is_node_owner(p))
                || can_claim_unique(prev_nk_owner, &self.peers, new);
            let cof_claimable = prev_cof_owner.is_some_and(|p| !self.is_node_owner(p))
                || can_claim_unique(prev_cof_owner, &self.peers, new);
            if nk_claimable && cof_claimable {
                if let Some(prev) = prev_nk_owner
                    && prev != id
                {
                    displaced_nk_owners.push(prev);
                }
                if let Some(prev) = prev_cof_owner
                    && prev != id
                    && !displaced_nk_owners.contains(&prev)
                {
                    displaced_nk_owners.push(prev);
                }
                self.index_state.nk_idx.insert(new.node_key, id);
                self.index_state.nk_cofactor_idx.insert(new_cid, id);
                self.index_state
                    .nk_cofactor_by_key
                    .insert(new.node_key, new_cid);
            }
        }
        let won_nk = !new.unsigned_peer_api_only
            && new_canonical
            && self.index_state.nk_idx.get(&new.node_key) == Some(&id)
            && new_cof.is_some_and(|cid| self.index_state.nk_cofactor_idx.get(&cid) == Some(&id));
        let incoming_control_rank = (
            won_nk,
            peer_tier(new),
            new.in_local_tailnet(local_tn),
            core::cmp::Reverse(new.stable_id.0.clone()),
        );
        let owner_rank = |owner: PeerId, n: &Node| {
            (
                self.is_node_owner(owner),
                peer_tier(n),
                n.in_local_tailnet(local_tn),
                core::cmp::Reverse(n.stable_id.0.clone()),
            )
        };
        let claim_control = self
            .index_state
            .control_idx
            .get(&new.id)
            .copied()
            .is_none_or(|owner| {
                owner == id
                    || self.peers.get(&owner).is_none_or(|owner_node| {
                        incoming_control_rank > owner_rank(owner, owner_node)
                    })
            });
        if claim_control {
            self.index_state.control_idx.insert(new.id, id);
        }
        let need_full_rebuild = !displaced_nk_owners.is_empty()
            || (old_owned_nk
                && (!won_nk
                    || old.is_some_and(|o| {
                        o.node_key != new.node_key
                            || (is_live(o) && !is_live(new))
                            || (o.in_local_tailnet(local_tn) && !new.in_local_tailnet(local_tn))
                    })));
        for loser in displaced_nk_owners {
            if let Some(ln) = self.peers.get(&loser) {
                let lcid = self.cached_node_key_cofactor(&ln.node_key);
                delete_if_owned(&mut self.index_state.nk_idx, &ln.node_key, loser);
                if !self.index_state.nk_idx.contains_key(&ln.node_key) {
                    self.index_state.nk_cofactor_by_key.remove(&ln.node_key);
                }
                if let Some(lcid) = lcid {
                    delete_if_owned(&mut self.index_state.nk_cofactor_idx, &lcid, loser);
                }
                if let Some(dk) = &ln.disco_key {
                    delete_if_owned(&mut self.index_state.disco_idx, dk, loser);
                }
                delete_if_owned(
                    &mut self.index_state.name_idx,
                    &canon_name(&ln.hostname),
                    loser,
                );
                if let Some(fqdn) = ln.fqdn_opt(false) {
                    delete_if_owned(&mut self.index_state.name_idx, &canon_name(&fqdn), loser);
                }
                if !ln.tailnet_address.ipv4.addr().is_unspecified() {
                    delete_ip_if_owned(
                        &mut self.index_state.ip_idx,
                        ln.tailnet_address.ipv4.into(),
                        loser,
                    );
                }
                if !ln.tailnet_address.ipv6.addr().is_unspecified() {
                    delete_ip_if_owned(
                        &mut self.index_state.ip_idx,
                        ln.tailnet_address.ipv6.into(),
                        loser,
                    );
                }
                for sec_net in Self::secondary_host_prefixes(ln) {
                    delete_ip_if_owned(&mut self.index_state.ip_idx, sec_net, loser);
                }
                for &route in &ln.accepted_routes {
                    self.index_state.remove_route(route, loser);
                }
            }
        }

        if let Some(old_node) = old
            && let Some(old_dk) = &old_node.disco_key
            && (!won_nk || old_node.disco_key != new.disco_key)
        {
            delete_if_owned(&mut self.index_state.disco_idx, old_dk, id);
        }
        if won_nk
            && let Some(dk) = &new.disco_key
            && can_claim_unique(
                self.index_state.disco_idx.get(dk).copied(),
                &self.peers,
                new,
            )
            && (is_live(new)
                || !self
                    .index_state
                    .inactive_disco_idx
                    .get(dk)
                    .and_then(|oid| self.peers.get(oid))
                    .is_some_and(|n| is_live(n)))
        {
            self.index_state.disco_idx.insert(*dk, id);
        }

        // Store both `hostname` and fqdn (no trailing dot) in the `name_idx` index for signed
        // `won_nk` peers only (`[H-09]`).
        if let Some(old_node) = old
            && (!won_nk || old_node.hostname != new.hostname || old_node.tailnet != new.tailnet)
        {
            delete_if_owned(
                &mut self.index_state.name_idx,
                &canon_name(&old_node.hostname),
                id,
            );
            if let Some(fqdn) = old_node.fqdn_opt(false) {
                delete_if_owned(&mut self.index_state.name_idx, &canon_name(&fqdn), id);
            }
        }
        if won_nk {
            if Self::bare_hostname_allowed(self.local_tailnet.as_deref(), new) {
                let host_key = canon_name(&new.hostname);
                let allow_host_claim = match self.index_state.name_idx.get(&host_key).copied() {
                    None => true,
                    Some(owner) if owner == id => true,
                    Some(owner) => match self.peers.get(&owner) {
                        None => true,
                        Some(owner_node) if is_live(new) && is_live(owner_node) => {
                            let local_tn = self.local_tailnet.as_deref();
                            (!new.in_local_tailnet(local_tn), &new.stable_id)
                                < (
                                    !owner_node.in_local_tailnet(local_tn),
                                    &owner_node.stable_id,
                                )
                        }
                        Some(owner_node) => is_live(new) || !is_live(owner_node),
                    },
                };
                if allow_host_claim {
                    self.index_state.name_idx.insert(host_key, id);
                }
            }
            if let Some(fqdn) = new.fqdn_opt(false) {
                let fqdn_key = canon_name(&fqdn);
                let allow_fqdn_claim = match self.index_state.name_idx.get(&fqdn_key).copied() {
                    None => true,
                    Some(owner) if owner == id => true,
                    Some(owner) => match self.peers.get(&owner) {
                        None => true,
                        Some(owner_node) if is_live(new) && is_live(owner_node) => {
                            let local_tn = self.local_tailnet.as_deref();
                            (!new.in_local_tailnet(local_tn), &new.stable_id)
                                < (
                                    !owner_node.in_local_tailnet(local_tn),
                                    &owner_node.stable_id,
                                )
                        }
                        Some(owner_node) => is_live(new) || !is_live(owner_node),
                    },
                };
                if allow_fqdn_claim {
                    self.index_state.name_idx.insert(fqdn_key, id);
                }
            }
        }

        let old_live_snapshot = old
            .filter(|o| {
                // Any identity change, tier drop, or in-local-tailnet downgrade vacates the old
                // record's `control_idx` claim so a better-ranked remaining record with the same
                // control id can take over (rehomed below); the `peer_tier(o) > 0` gate is gone so
                // unsigned peers rehome too (`[3A-8]`).
                let dropped_control = o.id != new.id
                    || peer_tier(new) < peer_tier(o)
                    || (o.in_local_tailnet(local_tn) && !new.in_local_tailnet(local_tn));
                dropped_control
                    || (is_live(o)
                        && (!is_live(new)
                            || !won_nk
                            || o.node_key != new.node_key
                            || o.disco_key != new.disco_key
                            || (o.hostname != new.hostname
                                && canon_name(&o.hostname) != canon_name(&new.hostname))
                            || ((o.hostname != new.hostname || o.tailnet != new.tailnet)
                                && o.fqdn_opt(false) != new.fqdn_opt(false))
                            || o.tailnet_address != new.tailnet_address
                            || o.addresses != new.addresses))
            })
            .cloned();

        if let Some(old_node) = old
            && (!won_nk
                || old_node.tailnet_address != new.tailnet_address
                || old_node.addresses != new.addresses)
        {
            if !old_node.tailnet_address.ipv4.addr().is_unspecified() {
                delete_ip_if_owned(
                    &mut self.index_state.ip_idx,
                    old_node.tailnet_address.ipv4.into(),
                    id,
                );
            }
            if !old_node.tailnet_address.ipv6.addr().is_unspecified() {
                delete_ip_if_owned(
                    &mut self.index_state.ip_idx,
                    old_node.tailnet_address.ipv6.into(),
                    id,
                );
            }
            for sec_net in Self::secondary_host_prefixes(old_node) {
                delete_ip_if_owned(&mut self.index_state.ip_idx, sec_net, id);
            }
        }
        if won_nk {
            if ts_control::is_valid_self_v4_prefix(new.tailnet_address.ipv4) {
                let v4_net: ipnet::IpNet = new.tailnet_address.ipv4.into();
                if can_claim_unique(
                    self.index_state.ip_idx.lookup_prefix_exact(v4_net).copied(),
                    &self.peers,
                    new,
                ) {
                    self.index_state.ip_idx.insert(v4_net, id);
                }
            }
            if ts_control::is_valid_self_v6_prefix(new.tailnet_address.ipv6) {
                let v6_net: ipnet::IpNet = new.tailnet_address.ipv6.into();
                if can_claim_unique(
                    self.index_state.ip_idx.lookup_prefix_exact(v6_net).copied(),
                    &self.peers,
                    new,
                ) {
                    self.index_state.ip_idx.insert(v6_net, id);
                }
            }
            for sec_net in Self::secondary_host_prefixes(new) {
                if can_claim_unique(
                    self.index_state
                        .ip_idx
                        .lookup_prefix_exact(sec_net)
                        .copied(),
                    &self.peers,
                    new,
                ) {
                    self.index_state.ip_idx.insert(sec_net, id);
                }
            }
        }

        if let Some(old_node) = old
            && (!won_nk || new.expired || old_node.accepted_routes != new.accepted_routes)
        {
            for &route in &old_node.accepted_routes {
                self.index_state.remove_route(route, id);
            }
        }
        if won_nk
            && !new.expired
            && old.is_none_or(|o| {
                !old_owned_nk || o.expired || o.accepted_routes != new.accepted_routes
            })
        {
            for &route in &new.accepted_routes {
                self.index_state.route_idx.modify(route, |val| {
                    if let Some(val) = val {
                        if !val.contains(&id) {
                            val.push(id);
                        }
                        return RouteModification::Noop;
                    }
                    RouteModification::Insert(smallvec::smallvec![id])
                });
            }
        }

        if new.unsigned_peer_api_only || new.expired {
            self.set_inactive_disco_key(id, None);
        }

        self.peers.insert(id, Arc::new(new.clone()));
        if need_full_rebuild {
            self.rebuild_unique_indices();
        } else if let Some(old_node) = old_live_snapshot {
            self.rehome_unique_indices(&old_node);
        }

        id
    }

    /// Remove a peer by a given indexed field.
    pub fn remove(&mut self, field: &dyn IndexedField) -> Option<(PeerId, Node)> {
        let id = field.lookup(self)?;
        let node = Arc::unwrap_or_clone(self.peers.remove(&id)?);
        let dep_cid = self.cached_node_key_cofactor(&node.node_key);
        let vacated_nk = self.index_state.nk_idx.get(&node.node_key) == Some(&id)
            || dep_cid.is_some_and(|cid| self.index_state.nk_cofactor_idx.get(&cid) == Some(&id));
        self.index_state.remove(id, &node);
        let has_sibling = vacated_nk
            && self.peers.values().any(|cand| {
                !cand.unsigned_peer_api_only
                    && (cand.node_key == node.node_key
                        || (dep_cid.is_some()
                            && self.cached_node_key_cofactor(&cand.node_key) == dep_cid))
            });
        self.vip_owners_cache.take();
        if has_sibling {
            self.rebuild_unique_indices();
        } else {
            self.rehome_unique_indices(&node);
        }

        Some((id, node))
    }

    /// Get the node with the given field.
    pub fn get(&self, field: &dyn IndexedField) -> Option<(PeerId, &Node)> {
        let id = field.lookup(self)?;
        let peer = self.peers.get(&id)?.as_ref();

        Some((id, peer))
    }

    /// Return the shared [`Arc<Node>`] handle for `id`, enabling O(1) COW inspection and sharing.
    pub fn node_arc(&self, id: &PeerId) -> Option<&Arc<Node>> {
        self.peers.get(id)
    }

    /// Mutate `online` in place via [`Arc::make_mut`] copy-on-write for the peer currently owning
    /// `control_id` without rebuilding indices or invalidating VIP caches (`online` is unindexed).
    pub fn set_online(&mut self, control_id: ts_control::NodeId, online: Option<bool>) -> bool {
        let Some(&pid) = self.index_state.control_idx.get(&control_id) else {
            return false;
        };
        let Some(entry) = self.peers.get_mut(&pid) else {
            return false;
        };
        if entry.online == online {
            return false;
        }
        Arc::make_mut(entry).online = online;
        true
    }

    /// Mutate `last_seen` in place via [`Arc::make_mut`] copy-on-write for the peer currently
    /// owning `control_id` without rebuilding indices or invalidating VIP caches.
    pub fn set_last_seen(
        &mut self,
        control_id: ts_control::NodeId,
        last_seen: Option<chrono::DateTime<chrono::Utc>>,
    ) -> bool {
        let Some(&pid) = self.index_state.control_idx.get(&control_id) else {
            return false;
        };
        let Some(entry) = self.peers.get_mut(&pid) else {
            return false;
        };
        if entry.last_seen == last_seen {
            return false;
        }
        Arc::make_mut(entry).last_seen = last_seen;
        true
    }

    /// Get the nodes with the closest matching route.
    pub fn get_route(&self, route: ipnet::IpNet) -> impl Iterator<Item = (PeerId, &Node)> {
        // this doesn't use IndexedField because more than one result can be returned

        self.index_state
            .route_idx
            .lookup_prefix(route)
            .into_iter()
            .flat_map(|x| x.iter())
            .filter_map(|&id| {
                let peer = self.peers.get(&id);
                debug_assert!(
                    peer.is_some(),
                    "route_idx peer {id:?} missing from PeerDb::peers"
                );
                peer.map(|node| (id, node.as_ref()))
            })
    }

    /// Check whether there is a peer with the given field in the db.
    pub fn has(&self, field: &dyn IndexedField) -> Option<PeerId> {
        field.lookup(self)
    }

    /// Resolve an inbound disco frame's sender key to the peer that owns it, accepting **either**
    /// of that peer's two known disco keys — Go [`endpoint.checkAndUpdateDiscoKey`].
    ///
    /// The active key is tried first, so a key that is one peer's active key and another peer's
    /// stale inactive one resolves to the peer that is actually using it. A key belonging to
    /// neither slot of any peer returns `None` and must be refused by the caller: that refusal is
    /// what stops an unknown disco key from opening a path or being attributed to a peer.
    ///
    /// Two peers can transiently claim the same key under netmap churn (see
    /// `disco_key_reassigned_across_peers_no_panic`); like every other index here the answer is the
    /// last writer's, never a panic.
    ///
    /// [`endpoint.checkAndUpdateDiscoKey`]: https://github.com/tailscale/tailscale/blob/9ea7cba44591e0cd840c6c94d23274dd222059bf/wgengine/magicsock/endpoint.go
    pub fn peer_by_known_disco_key(
        &self,
        key: &DiscoPublicKey,
    ) -> Option<(PeerId, &Node, DiscoKeyMatch)> {
        let is_live = |n: &Node| !n.expired && !n.unsigned_peer_api_only;
        let active = self
            .index_state
            .disco_idx
            .get(key)
            .copied()
            .filter(|&id| self.is_node_owner(id))
            .and_then(|id| {
                self.peers
                    .get(&id)
                    .map(|n| (id, n.as_ref(), DiscoKeyMatch::Active))
            });
        let inactive = self
            .index_state
            .inactive_disco_idx
            .get(key)
            .copied()
            .filter(|&id| self.is_node_owner(id))
            .and_then(|id| {
                self.peers
                    .get(&id)
                    .map(|n| (id, n.as_ref(), DiscoKeyMatch::Inactive))
            });
        match (active, inactive) {
            (Some((_, an, _)), Some(inact)) if !is_live(an) && is_live(inact.1) => Some(inact),
            (Some(act), _) => Some(act),
            (None, Some(inact)) => Some(inact),
            (None, None) => None,
        }
    }

    pub fn set_inactive_disco_key(&mut self, id: PeerId, key: Option<DiscoPublicKey>) {
        let is_owner = self.is_node_owner(id);
        let is_live = |n: &Node| !n.unsigned_peer_api_only && !n.expired;
        let local_tn = self.local_tailnet.as_deref();
        let inactive_local_conflict = key.is_some_and(|key| {
            self.peers
                .get(&id)
                .is_some_and(|n| is_live(n) && !n.in_local_tailnet(local_tn))
                && self
                    .index_state
                    .inactive_disco_idx
                    .get(&key)
                    .copied()
                    .is_some_and(|other| {
                        other != id
                            && self.is_node_owner(other)
                            && self
                                .peers
                                .get(&other)
                                .is_some_and(|n| is_live(n) && n.in_local_tailnet(local_tn))
                    })
        });
        let idx = &mut self.index_state;

        // Guarded remove, as everywhere else: only retract a mapping that is still ours.
        if let Some(previous) = idx.inactive_disco.remove(&id)
            && idx
                .inactive_disco_idx
                .get(&previous)
                .is_some_and(|&x| x == id)
        {
            idx.inactive_disco_idx.remove(&previous);
        }

        if let Some(key) = key
            && self.peers.get(&id).is_some_and(|n| is_live(n))
            && is_owner
        {
            let active_conflict = idx
                .disco_idx
                .get(&key)
                .copied()
                .is_some_and(|other| other != id && self.peers.get(&other).is_some_and(|n| is_live(n)));
            if active_conflict || inactive_local_conflict {
                return;
            }
            idx.inactive_disco.insert(id, key);
            if let Some(prev_owner) = idx.inactive_disco_idx.insert(key, id)
                && prev_owner != id
            {
                idx.inactive_disco.remove(&prev_owner);
            }
        }
    }

    /// Look up the peer's known-but-inactive disco key (if any) so `MagicSock` can probe both slots
    /// before a direct path is confirmed.
    pub fn inactive_disco_key(&self, id: PeerId) -> Option<DiscoPublicKey> {
        self.index_state.inactive_disco.get(&id).copied()
    }

    /// Record whether `id` holds an active TSMP-learned disco key not yet proven by
    /// node-key-authenticated inbound disco traffic.
    pub fn set_unverified_tsmp(&mut self, id: PeerId, unverified: bool) {
        if unverified {
            self.index_state.unverified_tsmp.insert(id);
        } else {
            self.index_state.unverified_tsmp.remove(&id);
        }
    }

    /// Whether `id` currently holds an unverified TSMP-learned disco key.
    pub fn is_unverified_tsmp(&self, id: PeerId) -> bool {
        self.index_state.unverified_tsmp.contains(&id)
    }

    /// Get a reference to the peer map.
    pub const fn peers(&self) -> &HashMap<PeerId, Arc<Node>> {
        &self.peers
    }

    /// Remove the nodes in the db that don't satisfy the predicate function.
    pub fn retain(&mut self, mut predicate: impl FnMut(PeerId, &Node) -> bool) {
        let mut removed: Vec<(bool, Option<[u8; 32]>, Arc<Node>)> = Vec::new();
        let idx = &mut self.index_state;
        self.peers.retain(|&id, node| {
            let retain = predicate(id, node);

            if !retain {
                let dep_cid = idx
                    .nk_cofactor_by_key
                    .get(&node.node_key)
                    .copied()
                    .or_else(|| Self::node_cofactor(node));
                let vacated_nk = idx.nk_idx.get(&node.node_key) == Some(&id)
                    || dep_cid.is_some_and(|c| idx.nk_cofactor_idx.get(&c) == Some(&id));
                idx.remove(id, node);
                removed.push((vacated_nk, dep_cid, Arc::clone(node)));
            }

            retain
        });
        if removed.is_empty() {
            return;
        }
        self.vip_owners_cache.take();
        let needs_rebuild = removed.iter().any(|(vacated_nk, dep_cid, dep)| {
            if !*vacated_nk {
                return false;
            }
            self.peers.values().any(|cand| {
                !cand.unsigned_peer_api_only
                    && (cand.node_key == dep.node_key
                        || (dep_cid.is_some()
                            && self.cached_node_key_cofactor(&cand.node_key) == *dep_cid))
            })
        });
        if needs_rebuild {
            self.rebuild_unique_indices();
        } else {
            for (_, _, node) in removed {
                self.rehome_unique_indices(&node);
            }
        }
    }

    /// Re-point any unique index entry previously owned by `departed` to another remaining live
    /// signed peer (or, if the slot is completely vacant, to a remaining expired signed peer) so
    /// an expired/unsigned transition or removal never hides a healthy sibling peer (`[M-05]`).
    fn rehome_unique_indices(&mut self, departed: &Node) {
        let is_live = |n: &Node| !n.expired && !n.unsigned_peer_api_only;
        let peer_tier = |n: &Node| -> u8 {
            if n.unsigned_peer_api_only {
                0
            } else if n.expired {
                1
            } else {
                2
            }
        };
        let local_tn = self.local_tailnet.as_deref();
        let is_nk_owner = |id: PeerId,
                           n: &Node,
                           nk_idx: &HashMap<NodePublicKey, PeerId>,
                           nk_cof: &HashMap<[u8; 32], PeerId>,
                           nk_cof_by_key: &HashMap<NodePublicKey, [u8; 32]>|
         -> bool {
            !n.unsigned_peer_api_only
                && nk_idx.get(&n.node_key) == Some(&id)
                && nk_cof_by_key
                    .get(&n.node_key)
                    .copied()
                    .or_else(|| Self::node_cofactor(n))
                    .is_some_and(|cid| nk_cof.get(&cid) == Some(&id))
        };
        let pick_candidate = |peers: &HashMap<PeerId, Arc<Node>>,
                              nk_idx: &HashMap<NodePublicKey, PeerId>,
                              nk_cof: &HashMap<[u8; 32], PeerId>,
                              nk_cof_by_key: &HashMap<NodePublicKey, [u8; 32]>,
                              require_live: bool,
                              require_owner: bool,
                              matches: &dyn Fn(&Node) -> bool|
         -> Option<PeerId> {
            peers
                .iter()
                .filter(|(id, n)| {
                    !n.unsigned_peer_api_only
                        && (!require_live || is_live(n))
                        && (!require_owner || is_nk_owner(**id, n, nk_idx, nk_cof, nk_cof_by_key))
                })
                .filter(|(_, n)| matches(n))
                .min_by_key(|(_, n)| {
                    (
                        u8::from(n.expired),
                        !n.in_local_tailnet(local_tn),
                        n.stable_id.0.as_str(),
                    )
                })
                .map(|(&id, _)| id)
        };
        let needs_rehome =
            |peers: &HashMap<PeerId, Arc<Node>>, owner: Option<PeerId>| -> (bool, bool) {
            match owner {
                None => (true, false),
                Some(id) => match peers.get(&id) {
                    None => (true, false),
                    Some(n) if !is_live(n) => (true, true),
                    Some(_) => (false, false),
                },
            }
        };

        // `nk_idx` and `nk_cofactor_idx` must move as a pair so the 1:1
        // `nk_idx[K] <-> nk_cofactor_idx[C]` invariant survives cofactor-collision shadow peers
        // (`[RT3 #8]`): both slots are re-pointed to ONE canonical candidate matching the departed
        // key, and only when each slot is vacant or held by the departed/non-live owner. A lone
        // half-slot is repaired only toward the live owner of the other half.
        let (need_nk, nk_live_only) = needs_rehome(
            &self.peers,
            self.index_state.nk_idx.get(&departed.node_key).copied(),
        );
        let dep_cid = self.cached_node_key_cofactor(&departed.node_key);
        let (need_cof, cof_live_only) = match dep_cid {
            Some(cid) => needs_rehome(
                &self.peers,
                self.index_state.nk_cofactor_idx.get(&cid).copied(),
            ),
            None => (true, false),
        };
        if need_nk && need_cof {
            if let Some(cand) = pick_candidate(
                &self.peers,
                &self.index_state.nk_idx,
                &self.index_state.nk_cofactor_idx,
                &self.index_state.nk_cofactor_by_key,
                nk_live_only || cof_live_only,
                false,
                &|n| {
                    ts_keys::is_canonical_x25519_public(&n.node_key.to_bytes())
                        && n.node_key == departed.node_key
                },
            ) {
                self.index_state.nk_idx.insert(departed.node_key, cand);
                if let Some(cid) = dep_cid {
                    self.index_state.nk_cofactor_idx.insert(cid, cand);
                    self.index_state
                        .nk_cofactor_by_key
                        .insert(departed.node_key, cid);
                }
            }
        } else if need_nk {
            // The cofactor slot is held by a live owner: only that owner may take the nk slot,
            // and only when its key is the departed key, so a colliding shadow never half-owns.
            if let Some(cid) = dep_cid
                && let Some(owner) = self.index_state.nk_cofactor_idx.get(&cid).copied()
                && self
                    .peers
                    .get(&owner)
                    .is_some_and(|n| n.node_key == departed.node_key)
            {
                self.index_state.nk_idx.insert(departed.node_key, owner);
                self.index_state
                    .nk_cofactor_by_key
                    .insert(departed.node_key, cid);
            }
        } else if need_cof && let Some(cid) = dep_cid {
            // The nk slot is held by a live owner whose key is the departed key: repair the
            // vacant cofactor half of the pair.
            if let Some(owner) = self.index_state.nk_idx.get(&departed.node_key).copied()
                && self
                    .peers
                    .get(&owner)
                    .is_some_and(|n| self.cached_node_key_cofactor(&n.node_key) == Some(cid))
            {
                self.index_state.nk_cofactor_idx.insert(cid, owner);
                self.index_state
                    .nk_cofactor_by_key
                    .insert(departed.node_key, cid);
            }
        }

        let best_control = self
            .peers
            .iter()
            .filter(|(_, n)| n.id == departed.id)
            .max_by_key(|(id, n)| {
                (
                    is_nk_owner(
                        **id,
                        n,
                        &self.index_state.nk_idx,
                        &self.index_state.nk_cofactor_idx,
                        &self.index_state.nk_cofactor_by_key,
                    ),
                    peer_tier(n),
                    n.in_local_tailnet(local_tn),
                    std::cmp::Reverse(n.stable_id.0.as_str()),
                )
            })
            .map(|(&id, _)| id);
        match best_control {
            Some(cand) => {
                self.index_state.control_idx.insert(departed.id, cand);
            }
            None => {
                self.index_state.control_idx.remove(&departed.id);
            }
        }

        if let Some(dk) = departed.disco_key {
            let (need_dk, live_only) =
                needs_rehome(&self.peers, self.index_state.disco_idx.get(&dk).copied());
            if need_dk
                && let Some(cand) = pick_candidate(
                    &self.peers,
                    &self.index_state.nk_idx,
                    &self.index_state.nk_cofactor_idx,
                    &self.index_state.nk_cofactor_by_key,
                    live_only,
                    true,
                    &|n| n.disco_key == Some(dk),
                )
            {
                self.index_state.disco_idx.insert(dk, cand);
            }
        }

        let mut vacated_names: Vec<(String, bool)> = Vec::with_capacity(2);
        let host_key = canon_name(&departed.hostname);
        vacated_names.push((host_key, true));
        if let Some(fqdn) = departed.fqdn_opt(false) {
            let fqdn_key = canon_name(&fqdn);
            if !vacated_names.iter().any(|(k, _)| k == &fqdn_key) {
                vacated_names.push((fqdn_key, false));
            }
        }
        let local_tn = self.local_tailnet.as_deref();
        for (key, is_bare_host) in vacated_names {
            let (need_name, live_only) =
                needs_rehome(&self.peers, self.index_state.name_idx.get(&key).copied());
            if need_name
                && let Some(cand) = pick_candidate(
                    &self.peers,
                    &self.index_state.nk_idx,
                    &self.index_state.nk_cofactor_idx,
                    &self.index_state.nk_cofactor_by_key,
                    live_only,
                    true,
                    &|n| {
                        (is_bare_host
                            && canon_name(&n.hostname) == key
                            && Self::bare_hostname_allowed(local_tn, n))
                            || n.fqdn_opt(false).is_some_and(|f| canon_name(&f) == key)
                    },
                )
            {
                self.index_state.name_idx.insert(key, cand);
            }
        }

        if ts_control::is_valid_self_v4_prefix(departed.tailnet_address.ipv4) {
            let v4_net: ipnet::IpNet = departed.tailnet_address.ipv4.into();
            let (need_v4, live_only) = needs_rehome(
                &self.peers,
                self.index_state.ip_idx.lookup_prefix_exact(v4_net).copied(),
            );
            if need_v4
                && let Some(cand) = pick_candidate(
                    &self.peers,
                    &self.index_state.nk_idx,
                    &self.index_state.nk_cofactor_idx,
                    &self.index_state.nk_cofactor_by_key,
                    live_only,
                    true,
                    &|n| {
                        ipnet::IpNet::from(n.tailnet_address.ipv4) == v4_net
                            || Self::secondary_host_prefixes(n).contains(&v4_net)
                    },
                )
            {
                self.index_state.ip_idx.insert(v4_net, cand);
            }
        }
        if ts_control::is_valid_self_v6_prefix(departed.tailnet_address.ipv6) {
            let v6_net: ipnet::IpNet = departed.tailnet_address.ipv6.into();
            let (need_v6, live_only) = needs_rehome(
                &self.peers,
                self.index_state.ip_idx.lookup_prefix_exact(v6_net).copied(),
            );
            if need_v6
                && let Some(cand) = pick_candidate(
                    &self.peers,
                    &self.index_state.nk_idx,
                    &self.index_state.nk_cofactor_idx,
                    &self.index_state.nk_cofactor_by_key,
                    live_only,
                    true,
                    &|n| {
                        ipnet::IpNet::from(n.tailnet_address.ipv6) == v6_net
                            || Self::secondary_host_prefixes(n).contains(&v6_net)
                    },
                )
            {
                self.index_state.ip_idx.insert(v6_net, cand);
            }
        }
        for sec_net in Self::secondary_host_prefixes(departed) {
            let (need_sec, live_only) = needs_rehome(
                &self.peers,
                self.index_state
                    .ip_idx
                    .lookup_prefix_exact(sec_net)
                    .copied(),
            );
            if need_sec
                && let Some(cand) = pick_candidate(
                    &self.peers,
                    &self.index_state.nk_idx,
                    &self.index_state.nk_cofactor_idx,
                    &self.index_state.nk_cofactor_by_key,
                    live_only,
                    true,
                    &|n| {
                        ipnet::IpNet::from(n.tailnet_address.ipv4) == sec_net
                            || ipnet::IpNet::from(n.tailnet_address.ipv6) == sec_net
                            || Self::secondary_host_prefixes(n).contains(&sec_net)
                    },
                )
            {
                self.index_state.ip_idx.insert(sec_net, cand);
            }
        }
    }
}

impl IndexState {
    /// Retract every index entry a departing (or replaced) peer holds.
    ///
    /// Every retraction is guarded by [`delete_if_owned`]: an entry is dropped only while it still
    /// maps to `id`. Control can hand a churning peer's tailnet IP, MagicDNS name, node key or
    /// disco key to a NEWER peer and deliver the new peer's upsert before the old peer's removal —
    /// and `PeerTracker::apply_peer_update` applies a delta's upserts before its removals, so
    /// that is the ordering this tree always uses. An unconditional delete here would wipe the
    /// live owner's entry, leaving a peer that is present and handshaking unresolvable by IP
    /// (whois, peerapi source checks) or by disco key until the next full netmap.
    fn remove(&mut self, id: PeerId, node: &Node) {
        let cid = self
            .nk_cofactor_by_key
            .get(&node.node_key)
            .copied()
            .or_else(|| PeerDb::node_cofactor(node));
        delete_if_owned(&mut self.nk_idx, &node.node_key, id);
        if !self.nk_idx.contains_key(&node.node_key) {
            self.nk_cofactor_by_key.remove(&node.node_key);
        }
        if let Some(cid) = cid {
            delete_if_owned(&mut self.nk_cofactor_idx, &cid, id);
        }
        delete_if_owned(&mut self.stableid_idx, &node.stable_id, id);
        delete_if_owned(&mut self.control_idx, &node.id, id);

        if !node.tailnet_address.ipv4.addr().is_unspecified() {
            delete_ip_if_owned(&mut self.ip_idx, node.tailnet_address.ipv4.into(), id);
        }
        if !node.tailnet_address.ipv6.addr().is_unspecified() {
            delete_ip_if_owned(&mut self.ip_idx, node.tailnet_address.ipv6.into(), id);
        }
        for sec_net in PeerDb::secondary_host_prefixes(node) {
            delete_ip_if_owned(&mut self.ip_idx, sec_net, id);
        }

        delete_if_owned(&mut self.name_idx, &canon_name(&node.hostname), id);

        if let Some(fqdn) = node.fqdn_opt(false) {
            delete_if_owned(&mut self.name_idx, &canon_name(&fqdn), id);
        }

        for route in &node.accepted_routes {
            self.remove_route(*route, id);
        }

        if let Some(disco) = &node.disco_key {
            delete_if_owned(&mut self.disco_idx, disco, id);
        }

        if let Some(key) = self.inactive_disco.remove(&id) {
            delete_if_owned(&mut self.inactive_disco_idx, &key, id);
        }
        self.unverified_tsmp.remove(&id);
    }

    /// Remove `route` from the `route_idx` idempotently (`[H-07]`).
    fn remove_route(&mut self, route: ipnet::IpNet, id: PeerId) {
        self.route_idx.modify(route, |val| match val {
            Some(val) => {
                val.retain(|&mut x| x != id);

                if val.is_empty() {
                    RouteModification::Remove
                } else {
                    RouteModification::Noop
                }
            }
            None => RouteModification::Noop,
        });
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.nk_idx.is_empty()
            && self.nk_cofactor_idx.is_empty()
            && self.nk_cofactor_by_key.is_empty()
            && self.stableid_idx.is_empty()
            && self.control_idx.is_empty()
            && self.ip_idx.size() == 0
            && self.name_idx.is_empty()
            && self.route_idx.size() == 0
            && self.disco_idx.is_empty()
            && self.inactive_disco_idx.is_empty()
            && self.inactive_disco.is_empty()
            && self.unverified_tsmp.is_empty()
    }
}

/// Retract `key` from `idx`, but only while it still maps to `id`.
///
/// The one rule every index retraction in this file obeys — Go's `deleteIfOwned`
/// (`ipn/ipnlocal/node_backend.go`). Under netmap churn an entry a peer used to own may already
/// have been re-pointed at a NEWER peer that inherited its address, name or key; retracting it
/// unconditionally would evict the live owner and strand a peer that is present and handshaking.
/// Never clobber another peer's entry — only ever your own. (An earlier version asserted ownership
/// instead and panicked the actor under concurrent joins.)
fn delete_if_owned<T: Eq + Hash>(idx: &mut Index<T>, key: &T, id: PeerId) {
    if idx.get(key).is_some_and(|&x| x == id) {
        idx.remove(key);
    }
}

/// [`delete_if_owned`] for the prefix-keyed IP index, which is a routing table rather than a map.
///
/// Matches on the EXACT prefix (`lookup_prefix_exact`), never a longest-prefix match: a peer owns
/// the entry for its own address, not for whatever covering route happens to answer a lookup.
fn delete_ip_if_owned(idx: &mut ts_bart::Table<PeerId>, prefix: ipnet::IpNet, id: PeerId) {
    if idx.lookup_prefix_exact(prefix).is_some_and(|&x| x == id) {
        idx.remove(prefix);
    }
}

/// Attempt to update the `idx` with the `new` node.
///
/// The `accessor` selects a set of fields to check (by `PartialEq`) for whether the `new`
/// node has changed compared to the `old` one:
///
/// - If the value returned by `accessor` is the same between `new` and `old`, nothing
///   happens.
/// - If the value has changed and `old` is `Some`, `remove(old, idx)` is called.
/// - If the value has changed, `insert(new, idx)` is called.
fn maybe_update<'n, T, Idx>(
    new: &'n Node,
    old: Option<&'n Node>,
    accessor: impl Fn(&'n Node) -> T,
    idx: &mut Idx,
    mut remove: impl FnMut(&'n Node, &mut Idx),
    mut insert: impl FnMut(&'n Node, &mut Idx),
) where
    T: PartialEq + 'n,
{
    match old {
        Some(old) if accessor(old) == accessor(new) => {
            return;
        }
        Some(x) => {
            remove(x, idx);
        }
        None => {}
    }

    insert(new, idx)
}

/// Specialization of [`maybe_update`] to work on [`Index`].
fn maybe_update_idx<T>(
    new: &Node,
    old: Option<&Node>,
    accessor: impl Fn(&Node) -> &T,
    idx: &mut Index<T>,
    new_id: PeerId,
) where
    T: Eq + Hash + Clone,
{
    maybe_update(
        new,
        old,
        &accessor,
        idx,
        |old, idx| {
            delete_if_owned(idx, accessor(old), new_id);
        },
        |new, idx| {
            idx.insert(accessor(new).clone(), new_id);
        },
    )
}

impl IndexedField for PeerId {
    fn lookup(&self, db: &PeerDb) -> Option<PeerId> {
        if db.peers.contains_key(self) {
            Some(*self)
        } else {
            None
        }
    }
}

impl IndexedField for NodePublicKey {
    fn lookup(&self, db: &PeerDb) -> Option<PeerId> {
        db.index_state.nk_idx.get(self).copied()
    }
}

impl IndexedField for DiscoPublicKey {
    fn lookup(&self, db: &PeerDb) -> Option<PeerId> {
        db.index_state.disco_idx.get(self).copied()
    }
}

impl IndexedField for StableNodeId {
    fn lookup(&self, db: &PeerDb) -> Option<PeerId> {
        db.index_state.stableid_idx.get(self).copied()
    }
}

impl IndexedField for ts_control::NodeId {
    fn lookup(&self, db: &PeerDb) -> Option<PeerId> {
        db.index_state.control_idx.get(self).copied()
    }
}

impl IndexedField for PeerName {
    fn lookup(&self, db: &PeerDb) -> Option<PeerId> {
        db.index_state.name_idx.get(&canon_name(self)).copied()
    }
}

impl IndexedField for &str {
    fn lookup(&self, db: &PeerDb) -> Option<PeerId> {
        db.index_state.name_idx.get(&canon_name(self)).copied()
    }
}

impl IndexedField for IpAddr {
    fn lookup(&self, db: &PeerDb) -> Option<PeerId> {
        db.index_state.ip_idx.lookup(*self).copied()
    }
}

#[cfg(test)]
mod test;
