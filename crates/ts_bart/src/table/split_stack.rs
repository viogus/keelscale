use core::net::IpAddr;

use crate::{RouteModification, RoutingTable, iptrie, node, table};

/// Routing table that segregates routes into independent IPv4 and IPv6 tables.
///
/// This is likely the kind of table you want unless you know you'll be
/// operating in an exclusively-single-stack environment and want to save the
/// slight runtime overhead of discriminating on address type.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct SplitStackTable<Node> {
    table4: table::SimpleTable<Node>,
    table6: table::SimpleTable<Node>,
}

impl<Node: Default> Default for SplitStackTable<Node> {
    fn default() -> Self {
        Self {
            table4: table::SimpleTable::empty_single_stack(),
            table6: table::SimpleTable::empty_single_stack(),
        }
    }
}

impl<T, C> SplitStackTable<crate::Node<T, C>>
where
    C: ?Sized + crate::Storage,
{
    /// The empty table.
    pub const EMPTY: Self = Self {
        table4: table::SimpleTable::EMPTY_SINGLE_STACK,
        table6: table::SimpleTable::EMPTY_SINGLE_STACK,
    };
}

impl<Node> SplitStackTable<Node>
where
    Node: node::StrideOps,
{
    /// Report the total number of IPv4 routes stored in the table.
    #[inline]
    pub fn size4(&self) -> usize {
        self.table4.size()
    }

    /// Report the total number of IPv6 routes stored in the table.
    #[inline]
    pub fn size6(&self) -> usize {
        self.table6.size()
    }

    /// Get a reference to the root node for the given ip stack.
    #[inline]
    pub const fn root(&self, ipv4: bool) -> &Node {
        if ipv4 {
            self.table4.root()
        } else {
            self.table6.root()
        }
    }

    /// Lookup the route that most closely covers `ip`, returning both the route
    /// value and the matched prefix length (0 for a default route `0.0.0.0/0`
    /// or `::/0`).
    #[inline]
    pub fn lookup_with_prefix_len(&self, ip: IpAddr) -> Option<(&Node::T, u8)> {
        self.stack_table(ip.is_ipv4())
            .lookup_prefix_lpm(ipnet::IpNet::from(ip))
            .map(|(net, val)| (val, net.prefix_len()))
    }

    #[inline]
    const fn stack_table(&self, ipv4: bool) -> &table::SimpleTable<Node> {
        if ipv4 { &self.table4 } else { &self.table6 }
    }

    #[inline]
    const fn stack_table_mut(&mut self, ipv4: bool) -> &mut table::SimpleTable<Node> {
        if ipv4 {
            &mut self.table4
        } else {
            &mut self.table6
        }
    }
}

impl<Node> RoutingTable for SplitStackTable<Node>
where
    Node: node::StrideOps,
{
    type Value = Node::T;

    #[inline]
    fn contains(&self, ip: IpAddr) -> bool {
        self.stack_table(ip.is_ipv4()).contains(ip)
    }

    #[inline]
    fn insert(&mut self, prefix: ipnet::IpNet, val: Node::T) -> Option<Node::T> {
        self.stack_table_mut(prefix.addr().is_ipv4())
            .insert(prefix, val)
    }

    #[inline]
    fn remove(&mut self, prefix: ipnet::IpNet) -> Option<Node::T> {
        self.stack_table_mut(prefix.addr().is_ipv4()).remove(prefix)
    }

    #[inline]
    fn modify_impl(
        &mut self,
        prefix: ipnet::IpNet,
        modify: &mut dyn FnMut(Option<&mut Node::T>) -> RouteModification<Node::T>,
    ) -> Option<Node::T> {
        self.stack_table_mut(prefix.addr().is_ipv4())
            .modify_impl(prefix, modify)
    }

    #[inline]
    fn clear(&mut self) {
        self.table4.clear();
        self.table6.clear();
    }

    #[inline]
    fn lookup(&self, ip: IpAddr) -> Option<&Node::T> {
        self.stack_table(ip.is_ipv4()).lookup(ip)
    }

    fn lookup_all(&self, ip: IpAddr) -> iptrie::LookupIter<'_, Self::Value> {
        self.stack_table(ip.is_ipv4()).lookup_all(ip)
    }

    #[inline]
    fn lookup_prefix_exact(&self, prefix: ipnet::IpNet) -> Option<&Node::T> {
        self.stack_table(prefix.addr().is_ipv4())
            .lookup_prefix_exact(prefix)
    }

    #[inline]
    fn lookup_prefix(&self, prefix: ipnet::IpNet) -> Option<&Node::T> {
        self.stack_table(prefix.addr().is_ipv4())
            .lookup_prefix(prefix)
    }

    #[inline]
    fn lookup_prefix_lpm(&self, prefix: ipnet::IpNet) -> Option<(ipnet::IpNet, &Node::T)> {
        self.stack_table(prefix.addr().is_ipv4())
            .lookup_prefix_lpm(prefix)
    }

    #[inline]
    fn size(&self) -> usize {
        self.table4.size() + self.table6.size()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RoutingTableExt, pfx};

    #[test]
    fn post_b654850_split_stack_prunes_empty_paths_to_empty_roots() {
        let mut t = SplitStackTable::<crate::DefaultNode<u32>>::default();
        t.insert(pfx!("10.0.0.1/32"), 1);
        t.insert(pfx!("2001:db8:1:2::/64"), 2);
        t.insert(pfx!("fd7a:115c:a1e0::1/128"), 3);
        t.remove(pfx!("10.0.0.1/32"));
        t.remove(pfx!("2001:db8:1:2::/64"));
        t.remove(pfx!("fd7a:115c:a1e0::1/128"));
        assert_eq!(t.size(), 0);
        assert!(t.root(true).is_empty(), "IPv4 root must be empty");
        assert!(t.root(false).is_empty(), "IPv6 root must be empty");

        let mut t_const = SplitStackTable::<crate::DefaultNode<u32>>::EMPTY;
        t_const.insert(pfx!("0a00:0001::/64"), 7);
        t_const.modify(pfx!("0a00:0001::/64"), |_| RouteModification::Remove);
        assert!(t_const.root(false).is_empty(), "EMPTY IPv6 root must prune");

        // Mixed-stack SimpleTable keeps v4 /32 intact when removing v6 /64 at depth 4.
        let mut simple = table::SimpleTable::<crate::DefaultNode<u32>>::EMPTY;
        simple.insert(pfx!("10.0.0.1/32"), 11);
        simple.insert(pfx!("0a00:0001::/64"), 22);
        assert_eq!(simple.remove(pfx!("0a00:0001::/64")), Some(22));
        assert_eq!(simple.lookup_prefix_exact(pfx!("10.0.0.1/32")), Some(&11));
    }
}
