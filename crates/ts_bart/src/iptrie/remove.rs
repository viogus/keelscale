use alloc::vec::Vec;

use crate::{
    BaseIndex,
    iptrie::{insert, util},
    node::{Child, StrideOps},
};

/// Remove the given `prefix` from the trie rooted at `node`.
pub fn remove<N>(node: &mut N, prefix: ipnet::IpNet) -> Option<N::T>
where
    N: StrideOps,
{
    remove_with_stack(node, prefix, false)
}

/// Remove the given `prefix` from a single-stack (pure IPv4 or pure IPv6) trie rooted at `node`.
pub fn remove_single_stack<N>(node: &mut N, prefix: ipnet::IpNet) -> Option<N::T>
where
    N: StrideOps,
{
    remove_with_stack(node, prefix, true)
}

fn remove_with_stack<N>(node: &mut N, prefix: ipnet::IpNet, single_stack: bool) -> Option<N::T>
where
    N: StrideOps,
{
    let prefix = prefix.trunc();

    let addr = prefix.addr();
    let octets = util::ip_octets(&addr);
    let (ret, removal) = remove_inner(node, octets, &prefix, single_stack);

    if let Some(removal) = removal {
        compress_removal_path(node, removal);
    }

    ret
}

fn remove_inner<Node>(
    mut node: &mut Node,
    octets: &[u8],
    prefix: &ipnet::IpNet,
    single_stack: bool,
) -> (Option<Node::T>, Option<RemovalInfo<Node::T>>)
where
    Node: StrideOps,
{
    let mut compression_root_depth: usize = 0;
    let (stride_count, overflow_bits) = util::stride_count_and_overflow(prefix);

    for (depth, octet) in octets.iter().copied().enumerate() {
        if depth == stride_count {
            let ret = node.remove_prefix(BaseIndex::from_prefix(octet, overflow_bits));
            let removal_info = if ret.is_some() {
                try_remove_last_child(
                    node,
                    octets,
                    depth,
                    prefix.addr().is_ipv4(),
                    single_stack,
                    compression_root_depth,
                )
            } else {
                None
            };

            return (ret, removal_info);
        }

        let Some(child) = node.get_child(octet) else {
            return (None, None);
        };

        let has_immediate_child = match child {
            // have a leaf at this address, but it doesn't match, bail
            Child::Leaf {
                prefix: ref leaf_prefix,
                ..
            } if leaf_prefix != prefix => return (None, None),
            // have a fringe at this address, but it doesn't match, bail
            Child::Fringe(..) if !util::is_fringe(depth, prefix) => return (None, None),
            Child::Fringe(..) | Child::Leaf { .. } => true,
            Child::Path(..) => false,
        };

        if has_immediate_child {
            let ret = node
                .remove_child(octet)
                .expect("child present at octet")
                .into_value();
            let removal_info = try_remove_last_child(
                node,
                octets,
                depth,
                prefix.addr().is_ipv4(),
                single_stack,
                compression_root_depth,
            );

            return (ret, removal_info);
        }

        // The new current node can't be deleted even if one of its children is, and is
        // therefore a new candidate compression root.
        let is_deletable = node.child_count() == 1 && node.prefix_count() == 0;
        if !is_deletable {
            compression_root_depth = depth;
        }

        // invariant: !has_immediate_child implies a path child at octet
        let root = node.get_child_mut(octet).expect("path child present");
        node = root.into_node().expect("child is a path node");
    }

    let ret = node.remove_prefix(BaseIndex::new(1));
    let removal_info = if ret.is_some() {
        try_remove_last_child(
            node,
            octets,
            octets.len(),
            prefix.addr().is_ipv4() && octets.len() < 4,
            single_stack,
            compression_root_depth,
        )
    } else {
        None
    };

    (ret, removal_info)
}

pub enum RemovalAction<T> {
    Reinsert { node_prefix: ipnet::IpNet, value: T },
    PruneEmpty { octets: Vec<u8> },
}

pub struct RemovalInfo<T> {
    compression_root_depth: usize,
    action: RemovalAction<T>,
}

pub fn try_remove_last_child<Node>(
    node: &mut Node,
    octets: &[u8],
    depth: usize,
    ipv4: bool,
    single_stack: bool,
    compression_root_depth: usize,
) -> Option<RemovalInfo<Node::T>>
where
    Node: StrideOps,
{
    if depth == compression_root_depth {
        // if we're current can't compress higher than the compression root, bail
        return None;
    }

    match (node.child_count(), node.prefix_count()) {
        (0, 0) => Some(RemovalInfo {
            compression_root_depth,
            action: RemovalAction::PruneEmpty {
                octets: octets[..depth].to_vec(),
            },
        }),
        (0, 1) => {
            if !single_stack && depth <= 4 {
                return None;
            }
            let idx = node.prefix_bitset().first_set().expect("prefix_count == 1");
            let idx = BaseIndex::new(idx as _);
            let value = node.remove_prefix(idx).expect("first_set prefix exists");

            Some(RemovalInfo {
                compression_root_depth,
                action: RemovalAction::Reinsert {
                    node_prefix: util::prefix_from_path(octets, depth, ipv4, idx),
                    value,
                },
            })
        }
        (1, 0) => {
            if !single_stack && depth <= 4 {
                return None;
            }
            let addr = node.child_bitset().first_set().expect("child_count == 1") as u8;

            if let Child::Path(..) = node.get_child(addr).expect("first_set child exists") {
                return None;
            }

            let (prefix, value) = match node.remove_child(addr).expect("first_set child exists") {
                Child::Fringe(val) => {
                    let prefix = util::fringe_prefix(octets, depth, ipv4, addr);
                    (prefix, val)
                }
                Child::Leaf { prefix, value } => (prefix, value),
                _ => unreachable!(),
            };

            Some(RemovalInfo {
                compression_root_depth,
                action: RemovalAction::Reinsert {
                    node_prefix: prefix,
                    value,
                },
            })
        }
        _ => None,
    }
}

pub fn compress_removal_path<Node>(root: &mut Node, info: RemovalInfo<Node::T>)
where
    Node: StrideOps,
{
    let mut compression_root = root;
    let octets_owned;
    let octets: &[u8] = match &info.action {
        RemovalAction::Reinsert { node_prefix, .. } => {
            octets_owned = util::ip_octets(&node_prefix.addr()).to_vec();
            &octets_owned
        }
        RemovalAction::PruneEmpty { octets } => octets.as_slice(),
    };

    for &octet in &octets[..info.compression_root_depth] {
        let root = compression_root
            .get_child_mut(octet)
            .expect("compression path child exists");
        compression_root = root
            .into_node()
            .expect("compression path child is a path node");
    }

    let addr = octets[info.compression_root_depth];
    let removed = compression_root.remove_child(addr);
    assert!(removed.is_some());

    if let RemovalAction::Reinsert { node_prefix, value } = info.action {
        insert::insert_inner(
            compression_root,
            node_prefix,
            value,
            info.compression_root_depth,
        );
    }
}
