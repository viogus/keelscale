use std::{
    collections::HashMap,
    fmt::{Debug, Formatter},
    hash::Hash,
    net::IpAddr,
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
    peers: HashMap<PeerId, Node>,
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
            && ts_keys::x25519_cofactor_id(&kb)
                .is_some_and(|cid| self.index_state.nk_cofactor_idx.get(&cid) == Some(&id))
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
            && ts_keys::x25519_cofactor_id(&kb)
                .is_some_and(|cid| self.index_state.nk_cofactor_idx.get(&cid) == Some(&id))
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
        let kb = incoming.node_key.to_bytes();
        if !ts_keys::is_canonical_x25519_public(&kb) {
            return false;
        }
        let Some(cid) = ts_keys::x25519_cofactor_id(&kb) else {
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
                let displaced = self.peers.iter().any(|(&sid, sn)| {
                    Some(sid) != incoming_id
                        && !sn.unsigned_peer_api_only
                        && ts_keys::is_canonical_x25519_public(&sn.node_key.to_bytes())
                        && (sn.node_key == incoming.node_key
                            || Self::node_cofactor(sn) == Some(cid))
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
        self.index_state.control_idx.clear();
        self.index_state.nk_idx.clear();
        self.index_state.nk_cofactor_idx.clear();
        self.index_state.disco_idx.clear();
        self.index_state.name_idx.clear();
        self.index_state.ip_idx = ts_bart::Table::default();
        self.index_state.route_idx = ts_bart::Table::default();
        let mut ordered: Vec<(PeerId, &Node)> = self.peers.iter().map(|(&id, n)| (id, n)).collect();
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
            self.index_state.control_idx.entry(node.id).or_insert(id);
            if node.unsigned_peer_api_only {
                continue;
            }
            let kb = node.node_key.to_bytes();
            let raw_cof = ts_keys::x25519_cofactor_id(&kb);
            if !ts_keys::is_canonical_x25519_public(&kb) {
                continue;
            }
            let Some(cid) = raw_cof else {
                continue;
            };
            if self.index_state.nk_idx.contains_key(&node.node_key)
                || self.index_state.nk_cofactor_idx.contains_key(&cid)
            {
                continue;
            }
            self.index_state.nk_idx.insert(node.node_key, id);
            self.index_state.nk_cofactor_idx.insert(cid, id);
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
                        .is_some_and(is_live))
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

        let old = self.peers.get(&id);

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
        let can_claim_control =
            |existing: Option<PeerId>, peers: &HashMap<PeerId, Node>, incoming: &Node| -> bool {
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
                if t_in < t_own {
                    return false;
                }
                if t_in == t_own
                    && owner_node.in_local_tailnet(local_tn)
                    && !incoming.in_local_tailnet(local_tn)
                {
                    return false;
                }
                true
            };
        let can_claim_unique =
            |existing: Option<PeerId>, peers: &HashMap<PeerId, Node>, incoming: &Node| -> bool {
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

        // `control_idx` tracks control node IDs for patch/delete routing with strict tier priority
        // (`unsigned=0 < expired=1 < live=2`) so neither unsigned nor expired records can shadow
        // a higher-priority peer (`[H-09]`).
        if let Some(old_node) = old
            && old_node.id != new.id
        {
            delete_if_owned(&mut self.index_state.control_idx, &old_node.id, id);
        }
        if can_claim_control(
            self.index_state.control_idx.get(&new.id).copied(),
            &self.peers,
            new,
        ) {
            self.index_state.control_idx.insert(new.id, id);
        }

        // `unsigned_peer_api_only` peers are excluded completely from `nk_idx`, `disco_idx`,
        // `name_idx`, `ip_idx`, and `route_idx`; `expired` peers never overwrite live signed peers
        // in shared indices (`[H-09]`). Enforce symmetric `won_nk` ownership with
        // `rebuild_unique_indices` and retract displaced losers.
        let old_owned_nk = old.is_some_and(|o| {
            self.index_state.nk_idx.get(&o.node_key) == Some(&id)
                && Self::node_cofactor(o)
                    .is_some_and(|c| self.index_state.nk_cofactor_idx.get(&c) == Some(&id))
        });
        if let Some(old_node) = old
            && (new.unsigned_peer_api_only || old_node.node_key != new.node_key)
        {
            delete_if_owned(&mut self.index_state.nk_idx, &old_node.node_key, id);
            if let Some(old_cid) = Self::node_cofactor(old_node) {
                delete_if_owned(&mut self.index_state.nk_cofactor_idx, &old_cid, id);
            }
        }
        let mut displaced_nk_owners: Vec<PeerId> = Vec::new();
        let new_kb = new.node_key.to_bytes();
        let new_canonical = ts_keys::is_canonical_x25519_public(&new_kb);
        let new_cof = if new_canonical {
            ts_keys::x25519_cofactor_id(&new_kb)
        } else {
            None
        };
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
            }
        }
        let won_nk = !new.unsigned_peer_api_only
            && new_canonical
            && self.index_state.nk_idx.get(&new.node_key) == Some(&id)
            && new_cof.is_some_and(|cid| self.index_state.nk_cofactor_idx.get(&cid) == Some(&id));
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
                delete_if_owned(&mut self.index_state.nk_idx, &ln.node_key, loser);
                if let Some(lcid) = Self::node_cofactor(ln) {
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
                    .is_some_and(is_live))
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
                let dropped_control =
                    peer_tier(o) > 0 && (peer_tier(new) < peer_tier(o) || o.id != new.id);
                dropped_control
                    || (is_live(o)
                        && (!is_live(new)
                            || !won_nk
                            || o.node_key != new.node_key
                            || o.disco_key != new.disco_key
                            || canon_name(&o.hostname) != canon_name(&new.hostname)
                            || o.fqdn_opt(false) != new.fqdn_opt(false)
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
        if won_nk && !new.expired {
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

        self.peers.insert(id, new.clone());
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
        let node = self.peers.remove(&id)?;
        let vacated_nk = self.index_state.nk_idx.get(&node.node_key) == Some(&id)
            || Self::node_cofactor(&node)
                .is_some_and(|cid| self.index_state.nk_cofactor_idx.get(&cid) == Some(&id));
        self.index_state.remove(id, &node);
        let has_sibling = vacated_nk && {
            let dep_cid = Self::node_cofactor(&node);
            self.peers.values().any(|cand| {
                !cand.unsigned_peer_api_only
                    && ts_keys::is_canonical_x25519_public(&cand.node_key.to_bytes())
                    && (cand.node_key == node.node_key
                        || (dep_cid.is_some() && Self::node_cofactor(cand) == dep_cid))
            })
        };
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
        let peer = self.peers.get(&id)?;

        Some((id, peer))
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
                peer.map(|node| (id, node))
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
            .and_then(|id| self.peers.get(&id).map(|n| (id, n, DiscoKeyMatch::Active)));
        let inactive = self
            .index_state
            .inactive_disco_idx
            .get(key)
            .copied()
            .filter(|&id| self.is_node_owner(id))
            .and_then(|id| {
                self.peers
                    .get(&id)
                    .map(|n| (id, n, DiscoKeyMatch::Inactive))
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
            && self.peers.get(&id).is_some_and(is_live)
            && is_owner
        {
            let active_conflict =
                idx.disco_idx.get(&key).copied().is_some_and(|other| {
                    other != id && self.peers.get(&other).is_some_and(is_live)
                });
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
    pub const fn peers(&self) -> &HashMap<PeerId, Node> {
        &self.peers
    }

    /// Remove the nodes in the db that don't satisfy the predicate function.
    pub fn retain(&mut self, mut predicate: impl FnMut(PeerId, &Node) -> bool) {
        let mut removed: Vec<(bool, Node)> = Vec::new();
        self.peers.retain(|&id, node| {
            let retain = predicate(id, node);

            if !retain {
                let vacated_nk = self.index_state.nk_idx.get(&node.node_key) == Some(&id)
                    || Self::node_cofactor(node)
                        .is_some_and(|c| self.index_state.nk_cofactor_idx.get(&c) == Some(&id));
                self.index_state.remove(id, node);
                removed.push((vacated_nk, node.clone()));
            }

            retain
        });
        if removed.is_empty() {
            return;
        }
        self.vip_owners_cache.take();
        let needs_rebuild = removed.iter().any(|(vacated_nk, dep)| {
            if !*vacated_nk {
                return false;
            }
            let dep_cid = Self::node_cofactor(dep);
            self.peers.values().any(|cand| {
                !cand.unsigned_peer_api_only
                    && ts_keys::is_canonical_x25519_public(&cand.node_key.to_bytes())
                    && (cand.node_key == dep.node_key
                        || (dep_cid.is_some() && Self::node_cofactor(cand) == dep_cid))
            })
        });
        if needs_rebuild {
            self.rebuild_unique_indices();
        } else {
            for (_, node) in removed {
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
                           nk_cof: &HashMap<[u8; 32], PeerId>|
         -> bool {
            let kb = n.node_key.to_bytes();
            !n.unsigned_peer_api_only
                && ts_keys::is_canonical_x25519_public(&kb)
                && nk_idx.get(&n.node_key) == Some(&id)
                && ts_keys::x25519_cofactor_id(&kb).is_some_and(|cid| nk_cof.get(&cid) == Some(&id))
        };
        let pick_candidate = |peers: &HashMap<PeerId, Node>,
                              nk_idx: &HashMap<NodePublicKey, PeerId>,
                              nk_cof: &HashMap<[u8; 32], PeerId>,
                              require_live: bool,
                              require_owner: bool,
                              matches: &dyn Fn(&Node) -> bool|
         -> Option<PeerId> {
            peers
                .iter()
                .filter(|(id, n)| {
                    !n.unsigned_peer_api_only
                        && (!require_live || is_live(n))
                        && (!require_owner || is_nk_owner(**id, n, nk_idx, nk_cof))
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
        let needs_rehome = |peers: &HashMap<PeerId, Node>, owner: Option<PeerId>| -> (bool, bool) {
            match owner {
                None => (true, false),
                Some(id) => match peers.get(&id) {
                    None => (true, false),
                    Some(n) if !is_live(n) => (true, true),
                    Some(_) => (false, false),
                },
            }
        };

        let cur_ctl_tier = self
            .index_state
            .control_idx
            .get(&departed.id)
            .copied()
            .and_then(|id| self.peers.get(&id))
            .map(peer_tier);
        if cur_ctl_tier.is_none_or(|t| t < 2)
            && let Some(cand) = self
                .peers
                .iter()
                .filter(|(_, n)| n.id == departed.id)
                .filter(|(_, n)| cur_ctl_tier.is_none_or(|t| peer_tier(n) > t))
                .min_by_key(|(_, n)| {
                    (
                        std::cmp::Reverse(peer_tier(n)),
                        !n.in_local_tailnet(local_tn),
                        n.stable_id.0.as_str(),
                    )
                })
                .map(|(&id, _)| id)
        {
            self.index_state.control_idx.insert(departed.id, cand);
        }

        let (need_nk, live_only) = needs_rehome(
            &self.peers,
            self.index_state.nk_idx.get(&departed.node_key).copied(),
        );
        if need_nk
            && let Some(cand) = pick_candidate(
                &self.peers,
                &self.index_state.nk_idx,
                &self.index_state.nk_cofactor_idx,
                live_only,
                false,
                &|n| {
                    ts_keys::is_canonical_x25519_public(&n.node_key.to_bytes())
                        && n.node_key == departed.node_key
                },
            )
        {
            self.index_state.nk_idx.insert(departed.node_key, cand);
        }
        if let Some(dep_cid) = Self::node_cofactor(departed) {
            let (need_cof, live_only) = needs_rehome(
                &self.peers,
                self.index_state.nk_cofactor_idx.get(&dep_cid).copied(),
            );
            if need_cof
                && let Some(cand) = pick_candidate(
                    &self.peers,
                    &self.index_state.nk_idx,
                    &self.index_state.nk_cofactor_idx,
                    live_only,
                    false,
                    &|n| {
                        ts_keys::is_canonical_x25519_public(&n.node_key.to_bytes())
                            && Self::node_cofactor(n) == Some(dep_cid)
                    },
                )
            {
                self.index_state.nk_cofactor_idx.insert(dep_cid, cand);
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
        delete_if_owned(&mut self.nk_idx, &node.node_key, id);
        if let Some(cid) = PeerDb::node_cofactor(node) {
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
mod test {
    use std::{
        collections::{HashMap, HashSet},
        net::{Ipv4Addr, Ipv6Addr, SocketAddr},
        num::NonZeroU32,
    };

    use proptest::{
        collection::{hash_set, vec},
        prelude::any,
        strategy::Strategy,
    };
    use rand::{
        RngExt,
        distr::{Alphanumeric, SampleString},
    };
    use ts_control::TailnetAddress;

    use super::*;

    fn rand_string(rng: &mut dyn rand::Rng, max_len: usize) -> String {
        let len = rng.random_range(1..max_len);
        Alphanumeric.sample_string(rng, len)
    }

    fn rand_route(rng: &mut dyn rand::Rng) -> ipnet::IpNet {
        if rng.random::<bool>() {
            let ip = rand_ipv4(rng);
            ipnet::Ipv4Net::new(ip, rand::random_range(0..=32))
                .unwrap()
                .trunc()
                .into()
        } else {
            let ip = rand_ipv6(rng);
            ipnet::Ipv6Net::new(ip, rand::random_range(0..=128))
                .unwrap()
                .trunc()
                .into()
        }
    }

    fn rand_ipv4(rng: &mut dyn rand::Rng) -> Ipv4Addr {
        Ipv4Addr::from_octets(rng.random::<[u8; 4]>())
    }

    fn rand_ipv6(rng: &mut dyn rand::Rng) -> Ipv6Addr {
        Ipv6Addr::from_segments(rng.random::<[u16; 8]>())
    }

    fn rand_tailnet_ipv4(rng: &mut dyn rand::Rng) -> Ipv4Addr {
        loop {
            let ip = Ipv4Addr::new(
                100,
                rng.random_range(64..=127),
                rng.random::<u8>(),
                rng.random::<u8>(),
            );
            if ts_control::is_valid_self_v4_prefix(ip.into()) {
                return ip;
            }
        }
    }

    fn rand_tailnet_ipv6(rng: &mut dyn rand::Rng) -> Ipv6Addr {
        loop {
            let segs = rng.random::<[u16; 5]>();
            let ip = Ipv6Addr::new(
                0xfd7a, 0x115c, 0xa1e0, segs[0], segs[1], segs[2], segs[3], segs[4],
            );
            if ts_control::is_valid_self_v6_prefix(ip.into()) {
                return ip;
            }
        }
    }

    fn rand_node() -> Node {
        let mut rng = rand::rng();
        let tailnet_address = TailnetAddress {
            ipv4: rand_tailnet_ipv4(&mut rng).into(),
            ipv6: rand_tailnet_ipv6(&mut rng).into(),
        };

        Node {
            stable_id: StableNodeId(rand_string(&mut rng, 32)),
            addresses: vec![tailnet_address.ipv4.into(), tailnet_address.ipv6.into()],
            tailnet_address,
            node_key: ts_keys::NodePrivateKey::from(rng.random::<[u8; 32]>()).public_key(),
            disco_key: rng
                .random::<bool>()
                .then_some(rng.random::<[u8; 32]>().into()),
            machine_key: rng
                .random::<bool>()
                .then_some(rng.random::<[u8; 32]>().into()),
            id: rng.random(),
            accepted_routes: (0..rng.random_range(0..32))
                .map(|_| rand_route(&mut rng))
                .collect(),

            hostname: rand_string(&mut rng, 32),
            user_id: rng.random(),
            tailnet: rng.random::<bool>().then_some(rand_string(&mut rng, 32)),

            node_key_expiry: None,
            expired: false,
            online: None,
            last_seen: None,
            underlay_addresses: vec![],
            derp_region: rng
                .random::<bool>()
                .then_some(ts_derp::RegionId(rng.random())),

            tags: (0..rng.random_range(0..8))
                .map(|_| rand_string(&mut rng, 32))
                .collect(),

            cap: Default::default(),
            cap_map: Default::default(),
            peerapi_port: None,
            peerapi_dns_proxy: false,
            is_wireguard_only: false,
            exit_node_dns_resolvers: vec![],
            peer_relay: false,
            ssh_host_keys: vec![],
            service_vips: Default::default(),
            unsigned_peer_api_only: false,
            unsigned_wire_caps: vec![],
        }
    }

    fn validate_indices(db: &PeerDb, node: &Node, id: PeerId) {
        let ipv4 = IpAddr::from(node.tailnet_address.ipv4.addr());
        let ipv6 = IpAddr::from(node.tailnet_address.ipv6.addr());
        let fqdn = node.fqdn_opt(false);

        let mut keys: Vec<&dyn IndexedField> = vec![&id, &node.node_key, &node.stable_id, &node.id];

        if !ts_control::is_valid_self_v4_prefix(node.tailnet_address.ipv4) {
            assert_eq!(ipv4.lookup(db), None);
        } else {
            keys.push(&ipv4);
        }

        if !ts_control::is_valid_self_v6_prefix(node.tailnet_address.ipv6) {
            assert_eq!(ipv6.lookup(db), None);
        } else {
            keys.push(&ipv6);
        }

        if let Some(disco) = &node.disco_key {
            keys.push(disco);
        }

        if let Some(fqdn) = &fqdn {
            keys.push(fqdn);
        }

        for k in keys {
            let lookup_id = k.lookup(db).unwrap();
            assert_eq!(lookup_id, id, "wrong id for key {k:?}");

            let (lookup_id, lookup_node) = db.get(k).unwrap();
            assert_eq!(lookup_id, id, "wrong id for key {k:?}");
            assert_eq!(lookup_node, node, "wrong node for key {k:?}");
        }

        // We don't know if the hostname collides, but it should resolve to something
        node.hostname.lookup(db).unwrap();

        for &route in &node.accepted_routes {
            // Generically we don't actually know if this node has the most specific match for this
            // route, but there should at least be one match, and all matches should have at least
            // one route that (inclusively) subsets our route.

            let routes = db.get_route(route).collect::<Vec<_>>();
            assert!(!routes.is_empty());

            for (found_id, found_node) in routes {
                if found_id == id {
                    assert_eq!(found_node, node);
                    break;
                }

                let has_subset = found_node
                    .accepted_routes
                    .iter()
                    .any(|found_route| route.contains(found_route));

                assert!(has_subset);
            }
        }
    }

    /// Assert that the node's routes are all present as the most specific routes in the
    /// db.
    fn assert_has_routes_exact(db: &PeerDb, node: &Node, id: PeerId) {
        for &route in &node.accepted_routes {
            let match_exists = db
                .get_route(route)
                .any(|(found_id, found_node)| found_id == id && found_node == node);

            assert!(match_exists);
        }
    }

    #[test]
    fn test_indices() {
        let mut db = PeerDb::default();
        let node = rand_node();
        let id = db.upsert(&node);

        validate_indices(&db, &node, id);
        assert_has_routes_exact(&db, &node, id);
    }

    #[test]
    fn test_names() {
        let mut db = PeerDb::default();

        let node1 = Node {
            hostname: "test".to_string(),
            tailnet: Some("ts.net".to_string()),
            ..rand_node()
        };
        let node2 = Node {
            hostname: "test".to_string(),
            tailnet: Some("ts2.net".to_string()),
            ..rand_node()
        };
        let node3 = Node {
            hostname: "test".to_string(),
            tailnet: None,
            ..rand_node()
        };

        let id1 = db.upsert(&node1);
        let id2 = db.upsert(&node2);
        let id3 = db.upsert(&node3);

        let nodes = [(id1, &node1), (id2, &node2), (id3, &node3)];

        for (id, node) in &nodes {
            validate_indices(&db, node, *id);
        }

        let (id, node) = db.get(&"test").unwrap();
        assert!(nodes.iter().any(|(x, _node)| *x == id));

        for &(x, curnode) in &nodes {
            if x == id {
                assert_eq!(node, curnode);
            } else {
                assert_ne!(node, curnode);
            }
        }

        let (id, node) = db.get(&"test.ts.net").unwrap();
        assert_eq!(id, id1);
        assert_eq!(node, &node1);

        let (id, node) = db.get(&"test.ts2.net").unwrap();
        assert_eq!(id, id2);
        assert_eq!(node, &node2);
    }

    #[test]
    fn test_name_lookup_is_canonicalized() {
        // MagicDNS names are case-insensitive and may carry a trailing dot; lookups must match
        // regardless of the caller's casing or trailing dot (tsnet `canonMapKey` parity).
        let mut db = PeerDb::default();

        let node = Node {
            hostname: "MixedCase".to_string(),
            tailnet: Some("Tail-Scale.ts.net".to_string()),
            ..rand_node()
        };
        let id = db.upsert(&node);

        // bare hostname: any case, no tailnet component
        assert_eq!(db.get(&"mixedcase").unwrap().0, id);
        assert_eq!(db.get(&"MIXEDCASE").unwrap().0, id);

        // fqdn: any case, with and without trailing dot
        assert_eq!(db.get(&"mixedcase.tail-scale.ts.net").unwrap().0, id);
        assert_eq!(db.get(&"MixedCase.Tail-Scale.TS.NET").unwrap().0, id);
        assert_eq!(db.get(&"mixedcase.tail-scale.ts.net.").unwrap().0, id);

        // removal must also canonicalize, leaving no dangling index entries
        db.remove(&id);
        assert!(db.get(&"mixedcase").is_none());
        assert!(db.get(&"mixedcase.tail-scale.ts.net").is_none());
        assert!(db.index_state.is_empty());
    }

    #[test]
    fn disco_key_reassigned_across_peers_no_panic() {
        // Under netmap churn, control can transiently move a disco_key from one peer to another
        // and then update the original peer. Before the fix, the old-value removal asserted the
        // disco entry still mapped back to the original peer and panicked the actor (tsr-gxq).
        let mut db = PeerDb::default();

        let disco: DiscoPublicKey = [7u8; 32].into();

        let node_a = Node {
            disco_key: Some(disco),
            ..rand_node()
        };
        let id_a = db.upsert(&node_a);

        // B claims the same disco_key (churn / transient reuse). The disco index now points at B.
        let node_b = Node {
            disco_key: Some(disco),
            ..rand_node()
        };
        let id_b = db.upsert(&node_b);
        assert_ne!(id_a, id_b);

        // Re-upsert A with no disco_key. The old-value removal must not panic even though the
        // disco entry now belongs to B.
        let node_a2 = Node {
            disco_key: None,
            ..node_a.clone()
        };
        let id_a2 = db.upsert(&node_a2);
        assert_eq!(id_a, id_a2);

        // The disco index should still resolve to the last writer (B), unharmed.
        assert_eq!(disco.lookup(&db), Some(id_b));
    }

    /// Ingress resolves either of a peer's two known disco keys, and refuses everything else.
    ///
    /// This is the `PeerDb` half of Go `endpoint.checkAndUpdateDiscoKey`: a peer mid-rotation is
    /// still sending under the key it has not switched away from, so that key has to attribute to
    /// it — while a key nobody registered must not resolve to anything.
    #[test]
    fn either_known_disco_key_resolves_on_ingress() {
        let mut db = PeerDb::default();

        let active: DiscoPublicKey = [1u8; 32].into();
        let inactive: DiscoPublicKey = [2u8; 32].into();
        let stranger: DiscoPublicKey = [3u8; 32].into();

        let node = Node {
            disco_key: Some(active),
            ..rand_node()
        };
        let id = db.upsert(&node);

        assert!(
            db.peer_by_known_disco_key(&inactive).is_none(),
            "a peer with one key resolves only that key"
        );

        db.set_inactive_disco_key(id, Some(inactive));

        let (got, _, matched) = db
            .peer_by_known_disco_key(&active)
            .expect("active resolves");
        assert_eq!((got, matched), (id, DiscoKeyMatch::Active));

        let (got, _, matched) = db
            .peer_by_known_disco_key(&inactive)
            .expect("the other known key resolves too");
        assert_eq!((got, matched), (id, DiscoKeyMatch::Inactive));

        assert!(
            db.peer_by_known_disco_key(&stranger).is_none(),
            "a key in neither slot is refused — the whole security value of the check"
        );
        assert_eq!(
            inactive.lookup(&db),
            None,
            "and the send-side disco index still carries only the active key"
        );

        // Retracting it (the peer's two slots collapsed to one) removes it from ingress too.
        db.set_inactive_disco_key(id, None);
        assert!(db.peer_by_known_disco_key(&inactive).is_none());

        // Removing the peer leaves no dangling entry in either index.
        db.set_inactive_disco_key(id, Some(inactive));
        db.remove(&id);
        assert!(db.peer_by_known_disco_key(&inactive).is_none());
        assert!(db.index_state.is_empty());
    }

    /// Two peers transiently claiming the same key, the ingress case of
    /// `disco_key_reassigned_across_peers_no_panic`.
    ///
    /// A key that is one peer's ACTIVE key and another's stale inactive one resolves to the peer
    /// actually using it — the active index is consulted first. Between two peers holding it
    /// inactive, the answer is the last writer's, exactly like every other index here, and
    /// retracting the loser's entry must not clobber the winner's.
    #[test]
    fn a_key_claimed_by_two_peers_resolves_to_the_one_using_it() {
        let mut db = PeerDb::default();

        let shared: DiscoPublicKey = [9u8; 32].into();

        let node_a = Node {
            disco_key: Some([1u8; 32].into()),
            ..rand_node()
        };
        let id_a = db.upsert(&node_a);
        db.set_inactive_disco_key(id_a, Some(shared));

        // B holds it inactive too — the later writer wins the inactive index.
        let node_b = Node {
            disco_key: Some([2u8; 32].into()),
            ..rand_node()
        };
        let id_b = db.upsert(&node_b);
        db.set_inactive_disco_key(id_b, Some(shared));
        assert_eq!(
            db.peer_by_known_disco_key(&shared)
                .map(|(id, _, m)| (id, m)),
            Some((id_b, DiscoKeyMatch::Inactive))
        );

        // A retracts its claim. The guarded remove must leave B's mapping alone.
        db.set_inactive_disco_key(id_a, None);
        assert_eq!(
            db.peer_by_known_disco_key(&shared)
                .map(|(id, _, m)| (id, m)),
            Some((id_b, DiscoKeyMatch::Inactive)),
            "retracting another peer's stale claim must not clobber the live one"
        );

        // C is actively using it. An active claim outranks any inactive one.
        let node_c = Node {
            disco_key: Some(shared),
            ..rand_node()
        };
        let id_c = db.upsert(&node_c);
        assert_eq!(
            db.peer_by_known_disco_key(&shared)
                .map(|(id, _, m)| (id, m)),
            Some((id_c, DiscoKeyMatch::Active)),
            "the peer sending under the key beats one that merely still knows it"
        );
    }

    #[test]
    fn ip_reassigned_across_peers_no_panic() {
        // Two peers transiently share a tailnet IP during churn, then the original changes IPs.
        // Before the fix, the ip_idx old-value removal asserted ownership and panicked (tsr-gxq).
        let mut db = PeerDb::default();

        let shared = TailnetAddress {
            ipv4: Ipv4Addr::new(100, 64, 0, 1).into(),
            ipv6: Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1).into(),
        };

        let node_a = Node {
            addresses: vec![shared.ipv4.into(), shared.ipv6.into()],
            tailnet_address: shared.clone(),
            ..rand_node()
        };
        let id_a = db.upsert(&node_a);

        // B claims the same tailnet IPs (churn). The ip index now points at B.
        let node_b = Node {
            addresses: vec![shared.ipv4.into(), shared.ipv6.into()],
            tailnet_address: shared.clone(),
            ..rand_node()
        };
        let id_b = db.upsert(&node_b);
        assert_ne!(id_a, id_b);

        // Re-upsert A with different IPs. The old-value removal must not panic even though the
        // shared IP entries now belong to B.
        let renumbered = TailnetAddress {
            ipv4: Ipv4Addr::new(100, 64, 0, 2).into(),
            ipv6: Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 2).into(),
        };
        let node_a2 = Node {
            addresses: vec![renumbered.ipv4.into(), renumbered.ipv6.into()],
            tailnet_address: renumbered,
            ..node_a.clone()
        };
        let id_a2 = db.upsert(&node_a2);
        assert_eq!(id_a, id_a2);

        // The shared IPs still resolve to the last writer (B), unharmed.
        assert_eq!(
            IpAddr::from(Ipv4Addr::new(100, 64, 0, 1)).lookup(&db),
            Some(id_b)
        );
        // A's new IP resolves to A.
        assert_eq!(
            IpAddr::from(Ipv4Addr::new(100, 64, 0, 2)).lookup(&db),
            Some(id_a)
        );
    }

    /// The removal path's half of the guard: a peer that LEAVES must not evict the entries a
    /// successor already took over.
    ///
    /// Control can hand a churning peer's tailnet IP, MagicDNS name, disco key or control node id
    /// to a newer peer and deliver the newer peer's upsert first — which is what
    /// `PeerTracker::apply_peer_update` does with every delta, since it applies upserts before
    /// removals. An unconditional retraction in `IndexState::remove` then wipes the live owner's
    /// rows, and a peer that is present and handshaking stops resolving by IP (whois, peerAPI
    /// source checks) or by disco key until the next full netmap.
    #[test]
    fn a_departing_peer_does_not_evict_its_successors_index_rows() {
        let mut db = PeerDb::default();

        let shared_ips = TailnetAddress {
            ipv4: Ipv4Addr::new(100, 64, 0, 7).into(),
            ipv6: Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 7).into(),
        };
        let shared_disco: DiscoPublicKey = [4u8; 32].into();
        let shared_node_key: NodePublicKey = [5u8; 32].into();
        let shared_control_id = 4242;

        let departing = Node {
            stable_id: StableNodeId("departing".to_string()),
            id: shared_control_id,
            hostname: "churny".to_string(),
            tailnet: Some("ts.net".to_string()),
            addresses: vec![shared_ips.ipv4.into(), shared_ips.ipv6.into()],
            tailnet_address: shared_ips.clone(),
            node_key: shared_node_key,
            disco_key: Some(shared_disco),
            accepted_routes: Vec::new(),
            ..rand_node()
        };
        let departing_id = db.upsert(&departing);

        // The successor inherits every one of those, and — the ordering that matters — is upserted
        // BEFORE the departing peer's removal arrives.
        let successor = Node {
            stable_id: StableNodeId("successor".to_string()),
            ..departing.clone()
        };
        let successor_id = db.upsert(&successor);
        assert_ne!(departing_id, successor_id);

        let (removed_id, _node) = db
            .remove(&departing.stable_id)
            .expect("the departing peer is still in the db under its own stable id");
        assert_eq!(removed_id, departing_id);

        assert_eq!(db.peers().len(), 1, "only the departing peer is gone");
        assert_eq!(
            departing.stable_id.lookup(&db),
            None,
            "and its own stable id no longer resolves"
        );

        for (what, got) in [
            (
                "tailnet ipv4",
                IpAddr::from(Ipv4Addr::new(100, 64, 0, 7)).lookup(&db),
            ),
            (
                "tailnet ipv6",
                IpAddr::from(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 7)).lookup(&db),
            ),
            ("hostname", "churny".lookup(&db)),
            ("fqdn", "churny.ts.net".lookup(&db)),
            ("disco key", shared_disco.lookup(&db)),
            ("node key", shared_node_key.lookup(&db)),
            ("control node id", shared_control_id.lookup(&db)),
            ("stable id", successor.stable_id.lookup(&db)),
        ] {
            assert_eq!(
                got,
                Some(successor_id),
                "the departing peer evicted the successor's {what}"
            );
        }
    }

    /// The successor's claim can also arrive in an EARLIER batch than the removal (Go's
    /// `MapResponse` reordering); the removal still must not evict it. Same guard, the ordering
    /// that reaches the db across two updates rather than inside one.
    #[test]
    fn a_departing_peers_inactive_disco_claim_does_not_evict_the_successors() {
        let mut db = PeerDb::default();

        let shared: DiscoPublicKey = [6u8; 32].into();

        let departing = Node {
            stable_id: StableNodeId("departing".to_string()),
            disco_key: Some([1u8; 32].into()),
            accepted_routes: Vec::new(),
            ..rand_node()
        };
        let departing_id = db.upsert(&departing);
        db.set_inactive_disco_key(departing_id, Some(shared));

        // The successor is now the one actually sending under that key.
        let successor = Node {
            stable_id: StableNodeId("successor".to_string()),
            disco_key: Some(shared),
            accepted_routes: Vec::new(),
            ..rand_node()
        };
        let successor_id = db.upsert(&successor);

        db.remove(&departing_id).expect("departing peer removed");

        assert_eq!(
            db.peer_by_known_disco_key(&shared)
                .map(|(id, _, m)| (id, m)),
            Some((successor_id, DiscoKeyMatch::Active)),
            "the departing peer's stale inactive claim must not take the live path with it"
        );
    }

    /// The other direction, so the guard cannot pass by simply never evicting anything: a peer
    /// removed while it still OWNS its rows must leave the indexes empty.
    #[test]
    fn a_peer_removed_while_it_owns_its_rows_leaves_no_index_entries() {
        let mut db = PeerDb::default();

        let node = Node {
            hostname: "solo".to_string(),
            tailnet: Some("ts.net".to_string()),
            disco_key: Some([3u8; 32].into()),
            accepted_routes: vec!["192.0.2.0/24".parse().unwrap()],
            ..rand_node()
        };
        let id = db.upsert(&node);
        db.set_inactive_disco_key(id, Some([4u8; 32].into()));
        validate_indices(&db, &node, id);

        db.remove(&id).expect("the peer is in the db");

        assert!(db.peers().is_empty());
        assert_eq!(node.node_key.lookup(&db), None);
        assert_eq!(node.stable_id.lookup(&db), None);
        assert_eq!(node.id.lookup(&db), None);
        assert_eq!(
            IpAddr::from(node.tailnet_address.ipv4.addr()).lookup(&db),
            None
        );
        assert_eq!(
            IpAddr::from(node.tailnet_address.ipv6.addr()).lookup(&db),
            None
        );
        assert_eq!("solo".lookup(&db), None);
        assert_eq!("solo.ts.net".lookup(&db), None);
        assert_eq!(node.disco_key.unwrap().lookup(&db), None);
        assert!(db.peer_by_known_disco_key(&[4u8; 32].into()).is_none());
        assert_eq!(db.get_route("192.0.2.0/24".parse().unwrap()).count(), 0);
        assert!(
            db.index_state.is_empty(),
            "an owned row must still be retracted — the guard is conditional, not a no-op"
        );
    }

    #[test]
    fn node_key_or_stableid_churn_no_panic() {
        // Exercises the generic `maybe_update_idx` path (node_key / stable_id / control_idx). A
        // peer re-registering with a node_key that another peer transiently claimed must not panic
        // the actor on the old-value removal (tsr-gxq).
        let mut db = PeerDb::default();

        let key: NodePublicKey = [9u8; 32].into();

        let node_a = Node {
            node_key: key,
            ..rand_node()
        };
        let id_a = db.upsert(&node_a);

        // B claims the same node_key (churn). The nk index now points at B.
        let node_b = Node {
            node_key: key,
            ..rand_node()
        };
        let id_b = db.upsert(&node_b);
        assert_ne!(id_a, id_b);

        // Re-upsert A with a fresh node_key. The old-value removal must not panic even though the
        // old node_key entry now belongs to B.
        let node_a2 = Node {
            node_key: [10u8; 32].into(),
            ..node_a.clone()
        };
        let id_a2 = db.upsert(&node_a2);
        assert_eq!(id_a, id_a2);

        // The churned node_key still resolves to B; A's fresh key resolves to A.
        assert_eq!(key.lookup(&db), Some(id_b));
        assert_eq!(NodePublicKey::from([10u8; 32]).lookup(&db), Some(id_a));
    }

    proptest::prop_compose! {
        fn ipv4net()(
            addr: Ipv4Addr,
            pfx in 0u8..=32,
        ) -> ipnet::Ipv4Net {
            ipnet::Ipv4Net::new(addr, pfx).unwrap().trunc()
        }
    }

    proptest::prop_compose! {
        fn ipv6net()(
            addr: Ipv6Addr,
            pfx in 0u8..=32,
        ) -> ipnet::Ipv6Net {
            ipnet::Ipv6Net::new(addr, pfx).unwrap().trunc()
        }
    }

    fn ipnet() -> impl Strategy<Value = ipnet::IpNet> {
        proptest::prop_oneof![
            ipv4net().prop_map(ipnet::IpNet::from),
            ipv6net().prop_map(ipnet::IpNet::from)
        ]
    }

    proptest::prop_compose! {
        // Lowercase only: names are canonicalized (case-insensitively) by `canon_name`, so the
        // `hash_set` uniqueness the node generators rely on must hold in canonical form too.
        // Mixed-case segments could collide after canonicalization and break index assertions.
        fn domain_segment()(
            seg in "[a-z][a-z0-9]*"
        ) -> String {
            seg
        }
    }

    proptest::prop_compose! {
        fn domain(max_count: usize)(
            segs in proptest::collection::vec(domain_segment(), 0..max_count)
        ) -> String {
            segs.join(".")
        }
    }

    type Key = [u8; 32];

    proptest::prop_compose! {
        // This is set up this way to ensure uniqueness among all the required-unique keys in a
        // node. The `hash_set`s ensure that all ids AND stable ids AND node keys etc. are unique.
        fn nodes(n: usize)(
            id in hash_set(any::<i64>(), n),
            stable_id in hash_set(".+", n),
            tags in vec(hash_set(".+", 0..32), n),
            accepted_routes in vec(hash_set(ipnet(), 0..32), n),
            node_key in hash_set(
                any::<Key>()
                    .prop_map(|k| ts_keys::NodePrivateKey::from(k).public_key().to_bytes())
                    .prop_filter("contributory", |k| {
                        ts_keys::is_canonical_x25519_public(k)
                            && ts_keys::x25519_cofactor_id(k).is_some()
                    }),
                n,
            ),
            machine_key in vec(any::<Option<Key>>(), n),
            disco_key in vec(any::<Option<Key>>(), n),
            ipv4 in hash_set(any::<Ipv4Addr>(), n),
            ipv6 in hash_set(any::<Ipv6Addr>(), n),
            name in hash_set(domain_segment(), n),
            tailnet in vec(domain(5), n),
            has_tailnet in vec(any::<bool>(), n),
            derp_region in vec(any::<Option<NonZeroU32>>(), n),
            underlay_addrs in vec(any::<HashSet<SocketAddr>>(), n),
        ) -> Vec<Node> {
            itertools::izip![
                id,
                stable_id,
                tags,
                accepted_routes,
                node_key,
                machine_key,
                disco_key,
                ipv4,
                ipv6,
                name,
                tailnet,
                has_tailnet,
                derp_region,
                underlay_addrs,
            ].map(|(
                id,
                stable_id,
                tags,
                mut accepted_routes,
                node_key,
                machine_key,
                disco_key,
                ipv4,
                ipv6,
                name,
                tailnet,
                has_tailnet,
                derp_region,
                underlay_addrs,
            )| {
                accepted_routes.insert(ipnet::Ipv4Net::from(ipv4).into());
                accepted_routes.insert(ipnet::Ipv6Net::from(ipv6).into());

                Node {
                    id,
                    stable_id: StableNodeId(stable_id),

                    hostname: name,
                    user_id: 0,
                    tailnet: has_tailnet.then_some(tailnet),

                    node_key: node_key.into(),
                    disco_key: disco_key.map(Into::into),
                    machine_key: machine_key.map(Into::into),

                    node_key_expiry: None,
                    expired: false,
            online: None,
            last_seen: None,

                    addresses: vec![
                        ipnet::IpNet::V4(ipv4.into()),
                        ipnet::IpNet::V6(ipv6.into()),
                    ],
                    tailnet_address: TailnetAddress {
                        ipv4: ipv4.into(),
                        ipv6: ipv6.into(),
                    },
                    tags: tags.into_iter().collect(),

                    derp_region: derp_region.map(ts_derp::RegionId),

                    accepted_routes: accepted_routes.into_iter().collect(),
                    underlay_addresses: underlay_addrs.into_iter().collect(),

                    cap: Default::default(),
                    cap_map: Default::default(),
                    peerapi_port: None,
                    peerapi_dns_proxy: false,
                    is_wireguard_only: false,
                    exit_node_dns_resolvers: vec![],
                    peer_relay: false,
                    ssh_host_keys: vec![],
                    service_vips: Default::default(),
                    unsigned_peer_api_only: false,
                    unsigned_wire_caps: vec![],
                }
            })
            .collect()
        }
    }

    proptest::proptest! {
        #[test]
        fn prop_one_node_indices(mut nodes in nodes(1)) {
            let node = nodes.pop().unwrap();

            let mut db = PeerDb::default();
            let id = db.upsert(&node);

            validate_indices(&db, &node, id);
            assert_has_routes_exact(&db, &node, id);
        }

        #[test]
        fn prop_many_nodes_indexed(nodes in nodes(16)) {
            let mut db = PeerDb::default();

            let mut nodes_by_id = HashMap::new();

            for node in &nodes {
                let id = db.upsert(node);
                nodes_by_id.insert(id, node.clone());
            }

            for (id, node) in &nodes_by_id {
                validate_indices(&db, node, *id);
            }
        }

        #[test]
        fn prop_remove(nodes in nodes(16)) {
            let mut db = PeerDb::default();

            let mut ids = vec![];

            for node in &nodes {
                ids.push((db.upsert(node), node));
            }

            for (id, node) in ids {
                let (removed_id, removed_node) = db.remove(&id).unwrap();

                proptest::prop_assert_eq!(removed_id, id);
                proptest::prop_assert_eq!(&removed_node, node);
            }

            proptest::prop_assert!(db.peers.is_empty());
            proptest::prop_assert!(db.index_state.is_empty());
        }
    }

    #[test]
    fn h07_duplicate_routes_with_overlapping_peer_remove_without_panic() {
        let mut db = PeerDb::default();
        let shared: ipnet::IpNet = "10.99.0.0/24".parse().unwrap();

        let mut peer_a = rand_node();
        peer_a.accepted_routes.clear();
        peer_a.accepted_routes.push(shared);
        peer_a.accepted_routes.push(shared); // duplicate route entry

        let mut peer_b = rand_node();
        peer_b.accepted_routes.clear();
        peer_b.accepted_routes.push(shared);

        let id_a = db.upsert(&peer_a);
        let id_b = db.upsert(&peer_b);

        // Updating and removing `peer_a` while `peer_b` still shares `10.99.0.0/24` must never panic.
        assert!(db.remove(&id_a).is_some());
        assert!(db.remove(&id_b).is_some());
        assert!(db.peers.is_empty());
        assert!(db.index_state.is_empty());
    }
}
