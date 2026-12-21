//! Operations for multi-level tries of IP-addressed nodes.
//!
//! Implementations assume that they are operating on the root of a trie,
//! i.e. depth 0.
//!
//! Strictly depends on the single-/stride-layer operations as abstracted by
//! [`StrideOps`].

use core::net::IpAddr;

use crate::{
    base_index::BaseIndex,
    node::{Child, PrefixOpsExt, StrideOps},
};

mod insert;
mod lookup;
mod modify;
mod remove;
pub mod util;

pub use insert::insert;
pub use lookup::*;
pub use modify::{RouteModification, modify, modify_single_stack};
pub use remove::{remove, remove_single_stack};

/// The maximum depth of a path through an octet tree.
pub const MAX_DEPTH: usize = 16;

/// A path through tree octets.
pub type StridePath = [u8; MAX_DEPTH];

/// Report whether `ip` is covered by a route in the trie rooted at `node`.
///
/// # Examples
///
/// ```rust
/// # use ts_bart::{BaseIndex, iptrie::contains, StrideOpsExt, PrefixOpsExt};
/// // Maps 0.0.0.0/4 => 12
/// let node = ts_bart::DefaultNode::EMPTY.with_prefix(BaseIndex::from_prefix(0, 4), 12);
///
/// assert!(contains(&node, "0.1.2.3".parse().unwrap()));
/// assert!(!contains(&node, "128.1.2.3".parse().unwrap()));
/// ```
pub fn contains<N>(mut node: &N, ip: IpAddr) -> bool
where
    N: StrideOps,
{
    for &octet in util::ip_octets(&ip) {
        let index = BaseIndex::from_pfx_7(octet);

        if node.prefix_count() != 0 && node.supersets_prefix(index) {
            return true;
        }

        let Some(child) = node.get_child(octet) else {
            return false;
        };

        match child {
            Child::Path(n) => node = n,
            Child::Fringe(_) => return true,
            Child::Leaf { prefix, .. } => return prefix.contains(&ip),
        }
    }

    // A depth-4 node can carry an IPv4 `/32` at `BaseIndex::new(1)` when coexisting with a
    // longer IPv6 prefix sharing the first 4 octets (`[L-10]`).
    node.prefix_count() != 0 && node.get_prefix_exact(BaseIndex::new(1)).is_some()
}

#[cfg(test)]
mod test {
    use core::str::FromStr;

    use super::*;
    use crate::{Node, test_util::unique_prefixes};

    #[test]
    fn bart_examples_insert_get_delete() {
        let mut node = Node::<_>::EMPTY;

        let p1 = ipnet::IpNet::from_str("10.0.0.0/8").unwrap();
        let p2 = ipnet::IpNet::from_str("10.1.0.0/16").unwrap();
        let p3 = ipnet::IpNet::from_str("2001:db8::/32").unwrap();

        assert_eq!(None, insert::insert(&mut node, p1, 100usize));
        assert_eq!(None, insert::insert(&mut node, p2, 200usize));
        assert_eq!(None, insert::insert(&mut node, p3, 300usize));

        std::println!("post-insert: {node:#?}");

        assert_eq!(Some(200), lookup_prefix_exact(&node, p2).copied());
        assert_eq!(Some(100), remove::remove(&mut node, p1));
        assert_eq!(None, lookup_prefix_exact(&node, p1));

        std::println!("post-remove: {node:#?}");
    }

    fn test_insert_delete(
        pfxs: &[&str],
        want_pfxs: usize,
        want_leaves: usize,
        want_fringes: usize,
    ) {
        let mut node = Node::<_>::EMPTY;

        for &pfx in pfxs {
            insert::insert(&mut node, crate::pfx!(pfx), ());
            insert::insert(&mut node, crate::pfx!(pfx), ()); // check idempotency
        }

        let stats = node.stats();

        assert_eq!(want_pfxs, stats.prefix_count);
        assert_eq!(want_leaves, stats.leaf_count);
        assert_eq!(want_fringes, stats.fringe_count);

        for &pfx in pfxs {
            remove::remove(&mut node, crate::pfx!(pfx));
            remove::remove(&mut node, crate::pfx!(pfx)); // idempotency
        }

        let stats = node.stats();

        assert_eq!(0, stats.prefix_count);
        assert_eq!(0, stats.leaf_count);
        assert_eq!(0, stats.fringe_count);
    }

    #[test]
    fn bart_insert_delete_examples() {
        // empty
        test_insert_delete(&[], 0, 0, 0);

        // single prefix
        test_insert_delete(&["0.0.0.0/0"], 1, 0, 0);
        test_insert_delete(&["::/0"], 1, 0, 0);

        // single leaf
        test_insert_delete(&["0.0.0.0/32"], 0, 1, 0);
        test_insert_delete(&["::/32"], 0, 1, 0);

        // single fringe
        test_insert_delete(&["0.0.0.0/8"], 0, 0, 1);
        test_insert_delete(&["::/8"], 0, 0, 1);

        // many prefixes
        test_insert_delete(
            &["0.0.0.0/0", "0.0.0.0/1", "0.0.0.0/2", "0.0.0.0/3"],
            4,
            0,
            0,
        );
        test_insert_delete(&["::/0", "::/1", "::/2", "::/3"], 4, 0, 0);

        // many prefixes with many leaves
        test_insert_delete(
            &[
                // prefixes
                "0.0.0.0/0",
                "0.0.0.0/1",
                "0.0.0.0/2",
                "0.0.0.0/3",
                // leaves
                "0.0.0.0/9",
                "1.0.0.0/9",
                "2.0.0.0/9",
                "3.0.0.0/9",
            ],
            4,
            4,
            0,
        );
        test_insert_delete(
            &[
                "::/0", "::/1", "::/2", "::/3", // prefixes
                "::/9", "0100::/9", "0200::/9", "0300::/9", // leaves
            ],
            4,
            4,
            0,
        );

        // many prefixes with many leaves and fringes
        test_insert_delete(
            &[
                // prefixes
                "0.0.0.0/0",
                "0.0.0.0/1",
                "0.0.0.0/2",
                "0.0.0.0/3",
                // leaves
                "0.0.0.0/9",
                "1.0.0.0/9",
                "2.0.0.0/9",
                "3.0.0.0/9",
                // fringes
                "5.0.0.0/8",
                "6.0.0.0/8",
                "7.0.0.0/8",
                "8.0.0.0/8",
            ],
            4,
            4,
            4,
        );
        test_insert_delete(
            &[
                "::/0", "::/1", "::/2", "::/3", // prefixes
                "::/9", "0100::/9", "0200::/9", "0300::/9", // leaves
                "0400::/8", "0500::/8", "0600::/8", "0700::/8", // fringes
            ],
            4,
            4,
            4,
        );

        // deeper-level prefixes, leaves, fringes
        test_insert_delete(
            &[
                // prefixes level 1
                "0.0.0.0/9",
                "0.0.0.0/10",
                // leaf level 1
                "0.1.0.0/19",
                // fringes
                "0.2.0.0/16",
            ],
            2,
            1,
            1,
        );
        test_insert_delete(&["::/9", "::/10", "0010::/19", "0020::/16"], 2, 1, 1);

        // prefixes and fringes through level 2
        test_insert_delete(
            &[
                "0.0.0.0/12", // pfx in level 1
                "0.0.0.0/16", // fringe in level 1 -> prefix in level 2
                "0.0.0.0/24", // fringe at level 2
            ],
            2,
            0,
            1,
        );
        test_insert_delete(
            &[
                "::/12", // pfx in level 1
                "::/16", // fringe in level 1 -> prefix in level 2
                "::/24", // fringe at level 2
            ],
            2,
            0,
            1,
        );
    }

    proptest::proptest! {
        #[test]
        fn insert_remove(pfxs in unique_prefixes()) {
            const PRINT: bool = false;
            let mut node = Node::<()>::EMPTY;

            for pfx in &pfxs {
                if PRINT {
                    std::println!("insert {pfx}");
                }

                proptest::prop_assert!(insert(&mut node, *pfx, ()).is_none());
            }

            if PRINT {
                for (path, desc) in node.descendants(false) {
                    std::println!("{path:?}: {desc:#?}");
                }
            }

            let stats = node.stats();
            proptest::prop_assert_eq!(pfxs.len(), stats.leaf_count + stats.prefix_count + stats.fringe_count);

            for pfx in &pfxs {
                if PRINT {
                    std::println!("remove {pfx}");
                }

                proptest::prop_assert!(remove(&mut node, *pfx).is_some());
            }

            proptest::prop_assert!(node.is_empty());
        }
    }

    #[test]
    fn l10_depth4_contains_and_split_stack_v6_32_compression() {
        use crate::RoutingTable as _;

        // Single-trie depth-4 `BaseIndex::new(1)` coexistence: `contains` matches `lookup_address`.
        let mut node = Node::<u32>::EMPTY;
        let v4: ipnet::IpNet = "1.2.3.4/32".parse().unwrap();
        let v6_long: ipnet::IpNet = "0102:0304::1/128".parse().unwrap();
        let v4_ip: IpAddr = "1.2.3.4".parse().unwrap();
        let v6_long_ip: IpAddr = "0102:0304::1".parse().unwrap();
        assert!(insert(&mut node, v4, 42).is_none());
        assert!(insert(&mut node, v6_long, 99).is_none());
        assert!(contains(&node, v4_ip));
        assert_eq!(lookup_address(&node, v4_ip), Some(&42));
        assert!(contains(&node, v6_long_ip));

        // SplitStackTable: removing `::/33` while `::/32` survives at depth 4 must keep `::/32`
        // as an IPv6 prefix (never misclassified as IPv4 `0.0.0.0/32`).
        let mut table = crate::Table::<u32>::default();
        let v4_def: ipnet::IpNet = "0.0.0.0/0".parse().unwrap();
        let v6_32: ipnet::IpNet = "::/32".parse().unwrap();
        let v6_33: ipnet::IpNet = "::/33".parse().unwrap();
        assert!(table.insert(v4_def, 1).is_none());
        assert!(table.insert(v4, 2).is_none());
        assert!(table.insert(v6_32, 3).is_none());
        assert!(table.insert(v6_33, 4).is_none());

        assert_eq!(table.remove(v6_33), Some(4));
        assert_eq!(table.lookup_prefix_exact(v6_32), Some(&3));
        assert_eq!(table.lookup_prefix_exact(v4), Some(&2));
        assert_eq!(table.remove(v6_32), Some(3));
        assert_eq!(table.remove(v4), Some(2));
        assert_eq!(table.remove(v4_def), Some(1));
        assert_eq!(table.size4(), 0);
        assert_eq!(table.size6(), 0);
    }
}
