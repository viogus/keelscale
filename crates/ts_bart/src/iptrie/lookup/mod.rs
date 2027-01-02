use core::net::IpAddr;

use crate::{
    BaseIndex, iptrie,
    iptrie::util,
    node::{Child, StrideOps},
};

mod iter;

pub use iter::LookupIter;

/// Lookup the route entry for `prefix` exactly (supernets do not match).
pub fn lookup_prefix_exact<N>(mut node: &N, prefix: ipnet::IpNet) -> Option<&N::T>
where
    N: StrideOps,
{
    let prefix = prefix.trunc();
    let (last_octet_plus_one, last_bits) = util::stride_count_and_overflow(&prefix);

    for (depth, &octet) in util::ip_octets(&prefix.addr()).iter().enumerate() {
        if depth == last_octet_plus_one {
            return node.get_prefix_exact(BaseIndex::from_prefix(octet, last_bits));
        }

        match node.get_child(octet)? {
            Child::Path(child) => {
                node = child;
                continue;
            }
            Child::Leaf {
                prefix: leaf_prefix,
                value,
            } => {
                if prefix == leaf_prefix {
                    return Some(value);
                }
            }
            Child::Fringe(val) => {
                if util::is_fringe(depth, &prefix) {
                    return Some(val);
                }
            }
        }

        return None;
    }

    node.get_prefix_exact(BaseIndex::new(1))
}

/// Lookup the route entry (if any) that covers `addr`.
pub fn lookup_address<N>(mut node: &N, addr: IpAddr) -> Option<&N::T>
where
    N: StrideOps,
{
    // PERF(npry): semantically, this function is just `lookup_address_all(node, addr).next()`.
    // However, writing it like that compromises the benchmarks for this function by 30-40%.
    // Hunch on the cause is the direct returns from the Child::Leaf and Child::Fringe cases, as
    // compared to setting the child field on the iterator and having to check it on the first call
    // to `next`.

    let mut stack = heapless::Vec::<(&N, u8), { iptrie::MAX_DEPTH }>::new();
    let mut exhausted_path = true;

    for &octet in util::ip_octets(&addr) {
        if !node.prefix_bitset().is_empty() {
            stack
                .push((node, octet))
                .ok()
                .expect("stack fits MAX_DEPTH");
        }

        let Some(child) = node.get_child(octet) else {
            exhausted_path = false;
            break;
        };

        match child {
            Child::Path(n) => node = n,
            Child::Fringe(val) => return Some(val),
            Child::Leaf { prefix, value } => {
                if prefix.contains(&addr) {
                    return Some(value);
                }

                exhausted_path = false;
                break;
            }
        }
    }

    if exhausted_path && let Some(val) = node.get_prefix_exact(BaseIndex::new(1)) {
        return Some(val);
    }

    while let Some((node, octet)) = stack.pop() {
        if let Some((_top, val)) = node.lookup_index(BaseIndex::from_pfx_7(octet)) {
            return Some(val);
        }
    }

    None
}

/// Lookup all route entries (if any) that cover `addr`.
///
/// The iterator yields items in reverse prefix length order (most-specific to
/// least-specific).
///
/// # Examples
///
/// ```rust
/// # use ts_bart::{BaseIndex, PrefixOps, PrefixReadOps, PrefixOpsExt, StrideOpsExt};
/// let node = ts_bart::DefaultNode::EMPTY
///     .with_prefix(BaseIndex::from_prefix(0, 0), 3)
///     .with_prefix(BaseIndex::from_pfx_7(123), 2)
///     .with_child(123, ts_bart::DefaultNode::EMPTY.with_prefix(BaseIndex::from_prefix(4, 6), 1).into_child());
///
/// let matches = ts_bart::iptrie::lookup_address_all(&node, "123.4.0.0".parse().unwrap());
/// assert_eq!(vec![1, 2, 3], matches.copied().collect::<Vec<_>>());
/// ```
pub fn lookup_address_all<N>(mut node: &N, addr: IpAddr) -> LookupIter<'_, N::T>
where
    N: StrideOps,
{
    let mut iter = LookupIter::default();
    let mut exhausted_path = true;

    for &octet in util::ip_octets(&addr) {
        if !node.prefix_bitset().is_empty() {
            iter.stack
                .push((node, octet))
                .ok()
                .expect("stack fits MAX_DEPTH");
        }

        let Some(child) = node.get_child(octet) else {
            exhausted_path = false;
            break;
        };

        match child {
            Child::Path(n) => node = n,
            Child::Fringe(val) => {
                iter.value = Some(val);
                exhausted_path = false;
                break;
            }
            Child::Leaf { prefix, value } => {
                if prefix.contains(&addr) {
                    iter.value = Some(value);
                }
                exhausted_path = false;
                break;
            }
        }
    }

    if exhausted_path && iter.value.is_none() {
        iter.value = node.get_prefix_exact(BaseIndex::new(1));
    }

    iter
}

/// Lookup the route that best matches `prefix`.
pub fn lookup_prefix_lpm<N>(mut node: &N, prefix: ipnet::IpNet) -> Option<(ipnet::IpNet, &N::T)>
where
    N: StrideOps,
{
    // PERF(npry): bart-go also has a flag as an argument to this function that
    // selects whether to return the matched prefix or not. I took that out as
    // the result of benchmarking: returning Option<Option<IpNet>, &T>, which
    // would be the natural Rust-y way to express the return type, impedes NRVO
    // -- the benchmark for the return-lpm variant ends up spending most of its
    // time in a stack-to-stack copy of the resulting prefix because the
    // inner Option<IpNet> can't be assigned into the resulting IpNet.
    // Unconditionally returning the matched prefix actually saves about ~15%
    // for the lpm-return case, and doesn't meaningfully affect timing for the
    // non-lpm-return case.

    let prefix = prefix.trunc();
    let mut stack = heapless::Vec::<(&N, u8, usize), { iptrie::MAX_DEPTH }>::new();

    let (last_octet_plus_one, last_bits) = util::stride_count_and_overflow(&prefix);
    let mut exhausted_path = true;

    for (depth, &octet) in util::ip_octets(&prefix.addr()).iter().enumerate() {
        if depth > last_octet_plus_one {
            exhausted_path = false;
            break;
        }

        stack
            .push((node, octet, depth))
            .ok()
            .expect("stack fits MAX_DEPTH");

        let Some(child) = node.get_child(octet) else {
            exhausted_path = false;
            break;
        };

        match child {
            Child::Path(n) => node = n,
            Child::Leaf {
                prefix: leaf_prefix,
                value,
            } => {
                // The match arm binding `leaf_prefix` is the stored leaf's route; `prefix` is the
                // query. A path-compressed leaf is the LPM only when it actually covers the query: it
                // must be no more specific than the query (`leaf_prefix.len <= prefix.len`) AND
                // contain the query address. A leaf more specific than the query, or one that doesn't
                // contain it, is not a match — fall through to the ancestor stack-walk below (which
                // finds the longest covering prefix among the strided ancestors). This mirrors the
                // `Child::Fringe` arm just below, which likewise skips a fringe more specific than the
                // query. (Previously this binding shadowed `prefix`, making the comparison `leaf vs
                // leaf` — always a no-op — so any leaf reached in descent was returned unconditionally,
                // even when more specific than or not covering the query.)
                if leaf_prefix.prefix_len() > prefix.prefix_len()
                    || !leaf_prefix.contains(&prefix.addr())
                {
                    exhausted_path = false;
                    break;
                }

                return Some((leaf_prefix, value));
            }
            Child::Fringe(val) => {
                let fringe_prefix_len = (depth + 1) << 3;
                if fringe_prefix_len > prefix.prefix_len() as usize {
                    exhausted_path = false;
                    break;
                }

                let fringe_prefix =
                    ipnet::IpNet::new_assert(prefix.addr(), fringe_prefix_len as _).trunc();
                return Some((fringe_prefix, val));
            }
        }
    }

    if exhausted_path
        && last_octet_plus_one == util::ip_octets(&prefix.addr()).len()
        && let Some(val) = node.get_prefix_exact(BaseIndex::new(1))
    {
        return Some((prefix, val));
    }

    while let Some((node, octet, depth)) = stack.pop() {
        if node.prefix_count() == 0 {
            continue;
        }

        let idx = if depth == last_octet_plus_one {
            BaseIndex::from_prefix(octet, last_bits)
        } else {
            BaseIndex::from_pfx_7(octet)
        };

        let Some((top, val)) = node.lookup_index(idx) else {
            continue;
        };

        let lpm_prefix = ipnet::IpNet::new_assert(prefix.addr(), top.prefix_bits(depth)).trunc();
        return Some((lpm_prefix, val));
    }

    None
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::DefaultNode;

    #[test]
    fn lookup() {
        let mut node = DefaultNode::EMPTY;

        iptrie::insert(&mut node, crate::pfx!("0.0.0.0/0"), 2);

        let matches = lookup_address_all(&node, "1.2.3.4".parse().unwrap());
        assert_eq!(
            alloc::vec![2],
            matches.copied().collect::<alloc::vec::Vec<_>>()
        );

        iptrie::insert(&mut node, crate::pfx!("127.0.0.0/16"), 1);

        let matches = lookup_address_all(&node, "127.0.1.2".parse().unwrap());
        assert_eq!(
            alloc::vec![1, 2],
            matches.copied().collect::<alloc::vec::Vec<_>>()
        );
    }

    /// A path-compressed leaf MORE SPECIFIC than the query prefix must NOT be returned as the LPM:
    /// the query `10.20.0.0/16` is not covered by the stored `10.20.30.0/24`, so the lookup must
    /// yield `None`. This is the case the prior shadowing bug got wrong — it returned the first leaf
    /// reached in descent unconditionally (the self-comparison `leaf > leaf` never broke), so it
    /// would have answered `Some((10.20.30.0/24, _))` here.
    #[test]
    fn lpm_does_not_return_a_more_specific_leaf() {
        let mut node = DefaultNode::EMPTY;
        // A single multi-stride insert into an empty trie path-compresses into a `Child::Leaf` at the
        // root's child for the first octet, so the descent reaches it directly.
        iptrie::insert(&mut node, crate::pfx!("10.20.30.0/24"), 24u32);

        assert_eq!(None, lookup_prefix_lpm(&node, crate::pfx!("10.20.0.0/16")));
    }

    /// The positive direction (and the documented `lookup_prefix_lpm` contract): a leaf
    /// LESS-specific than the query DOES cover it and is the LPM. A `/24` query against a stored
    /// `/16` returns the `/16`; and an exact `/16` query against the stored `/16` returns it too
    /// (equal length, contains its own address). Both pass before and after the fix — they pin the
    /// behavior the fix must preserve while it removes the false positive above.
    #[test]
    fn lpm_returns_a_covering_less_specific_or_equal_leaf() {
        let mut node = DefaultNode::EMPTY;
        iptrie::insert(&mut node, crate::pfx!("10.20.0.0/16"), 16u32);

        assert_eq!(
            Some((crate::pfx!("10.20.0.0/16"), &16u32)),
            lookup_prefix_lpm(&node, crate::pfx!("10.20.30.0/24")),
            "a less-specific leaf must cover a more-specific query"
        );
        assert_eq!(
            Some((crate::pfx!("10.20.0.0/16"), &16u32)),
            lookup_prefix_lpm(&node, crate::pfx!("10.20.0.0/16")),
            "an equal-length leaf containing the query address is the LPM"
        );
    }

    #[test]
    fn m25_lpm_and_exact_truncate_returned_and_queried_host_bits() {
        let mut node = DefaultNode::EMPTY;
        iptrie::insert(&mut node, crate::pfx!("10.20.0.0/16"), 16u32);
        // Second child under `10.x` splits the leaf so `10.20.0.0/16` becomes a `Child::Fringe`!
        iptrie::insert(&mut node, crate::pfx!("10.16.0.0/12"), 12u32);

        // Fringe hit (`/16` on query `10.20.3.0/24`) must return truncated `10.20.0.0/16`, NOT `10.20.3.0/16`!
        let (fringe_net, &v1) = lookup_prefix_lpm(&node, crate::pfx!("10.20.3.0/24")).unwrap();
        assert_eq!(v1, 16u32);
        assert_eq!(fringe_net, crate::pfx!("10.20.0.0/16"));
        assert_eq!(fringe_net.addr(), fringe_net.network());

        // Stride-table hit (`/12` on query `10.19.3.0/24`) must return truncated `10.16.0.0/12`, NOT `10.19.3.0/12`!
        let (lpm_net, &v2) = lookup_prefix_lpm(&node, crate::pfx!("10.19.3.0/24")).unwrap();
        assert_eq!(v2, 12u32);
        assert_eq!(lpm_net, crate::pfx!("10.16.0.0/12"));
        assert_eq!(lpm_net.addr(), lpm_net.network());

        // Exact lookup with un-truncated host bits (`10.19.3.7/12`) must match `10.16.0.0/12`.
        let non_trunc: ipnet::IpNet = "10.19.3.7/12".parse().unwrap();
        assert_eq!(lookup_prefix_exact(&node, non_trunc), Some(&12u32));
    }
}
