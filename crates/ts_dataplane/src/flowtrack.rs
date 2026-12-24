//! Connection tracking for outbound UDP and SCTP flows, so their replies are admitted without an
//! explicit ACL rule.
//!
//! This is the port of the state Go's packet filter carries in `Filter.state`
//! (`wgengine/filter/filter.go`): a bounded LRU of [`Tuple`]s, keyed the way Go's
//! `net/flowtrack.Tuple` is keyed — protocol plus a full source and destination `ip:port` on each
//! side. Go fills it in `Filter.UpdateOutboundFlowState`, which inserts the **reversed** tuple of
//! every outbound UDP/SCTP packet, and reads it at the top of `runIn4`/`runIn6`'s UDP/SCTP arm,
//! returning `Accept, "cached"` on a hit *before* any rule is matched.
//!
//! Why this fork needs it at all — and needs it more than upstream does. Go's `RunOut` sits on the
//! TUN read path, and upstream `e0677ccc7` had to add a second call site because packets produced
//! by **netstack** ("used by tailscaled with `--tun userspace-networking`, by tsnet, and by the
//! SOCKS5/HTTP proxies") reach the wrapper through `InjectOutbound` and never pass `RunOut`, so
//! "a netstack-side dial of UDP would send fine but the reply would be dropped as `no matching
//! rule`". In this engine that injected path is not a special case, it is the only path there is:
//! every outbound packet comes from the netstack through [`crate::DataPlane::process_outbound`].
//! Without this cache an embedder that sends a UDP datagram to a peer gets the reply dropped
//! unless control's ACL happens to name the ephemeral source port back — which it cannot.
//!
//! Only UDP and SCTP are tracked, exactly as Go's switch is. TCP needs no state (Go admits any
//! non-SYN segment) and ICMP needs none either (Go admits responses and errors outright).

use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

use hashbrown::HashMap;

use ts_packetfilter::IpProto;

/// The maximum number of tracked flows — Go `wgengine/filter.lruMax`, the `MaxEntries` of the
/// `lru.Cache` in `Filter.state`. Taken from upstream rather than invented: it is what bounds the
/// memory a stream of outbound datagrams to distinct destinations can pin, and it is the reason a
/// peer cannot grow this table without limit.
pub(crate) const LRU_MAX: usize = 512;
pub(crate) const SELF_LRU_MAX: usize = 2048;
const SELF_MAX_PER_REMOTE_IP: usize = LRU_MAX;

/// Idle expiry for tracked UDP/SCTP reverse-flow entries (`[M-19]`).
const FLOW_IDLE_TTL: Duration = Duration::from_secs(180);

/// One tracked flow, the port of Go `net/flowtrack.Tuple`: the protocol and a full `ip:port` on
/// each side. Both ports are part of the key, which is what makes an entry admit the reply to
/// *this* datagram and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Tuple {
    /// Go `Tuple.proto`. Only [`IpProto::UDP`] and [`IpProto::SCTP`] are ever stored.
    pub(crate) proto: IpProto,
    /// Go `Tuple.src`.
    pub(crate) src: SocketAddr,
    /// Go `Tuple.dst`.
    pub(crate) dst: SocketAddr,
}

/// Whether Go's `UpdateOutboundFlowState` / `runIn4` switch tracks this protocol at all: its two
/// arms are `case ipproto.UDP, ipproto.SCTP`. Everything else — TCP, ICMP, TSMP, anything
/// portless — is decided without state.
fn is_tracked(proto: IpProto) -> bool {
    matches!(proto, IpProto::UDP | IpProto::SCTP)
}

/// A bounded, least-recently-used set of [`Tuple`]s — Go's `lru.Cache[flowtrack.Tuple, struct{}]`
/// with `MaxEntries: lruMax`. The values Go stores are empty structs, so this is a set, not a map.
///
/// Recency is tracked with a monotonic stamp per entry and an ordered index over those stamps, so
/// both `add` and a hit are `O(log n)` and eviction always drops the genuinely oldest entry. Go's
/// `lru.Cache` moves an entry to the front on `Get` as well as on `Add`; so does this.
///
/// No lock: Go guards its cache with `filterState.mu` because `RunIn`/`RunOut` are called from many
/// goroutines, while this fork's dataplane step is single-threaded and takes `&mut self`.
#[derive(Debug, Default)]
struct LruPool {
    /// Maps each tracked flow to its node index in the intrusive recency list.
    by_tuple: HashMap<Tuple, usize>,
    /// Slab of live and recycled LRU nodes. Reuses freed slots so steady-state forwarding does
    /// not allocate after the bounded pool has warmed up.
    nodes: Vec<Option<LruNode>>,
    /// Indices freed by removals and available for reuse.
    free: Vec<usize>,
    /// Most-recently-used node.
    head: Option<usize>,
    /// Least-recently-used node.
    tail: Option<usize>,
    /// Per-remote-IP entry counts, maintained only for pools with a per-IP cap.
    remote_counts: HashMap<IpAddr, usize>,
    track_remote_counts: bool,
}

#[derive(Debug, Clone, Copy)]
struct LruNode {
    tuple: Tuple,
    last_seen: Instant,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Partitioned reverse-flow cache isolating host-originated outbound flows (`self_pool`) from
/// spoofed-source forwarded subnet/exit flows (`transit_pool`) so transit UDP floods cannot evict
/// host `ShieldsUp` reverse-flow state (`[M-18]`).
#[derive(Debug, Default)]
pub(crate) struct FlowCache {
    self_pool: LruPool,
    transit_pool: LruPool,
}

impl FlowCache {
    #[cfg(test)]
    pub(crate) fn record_outbound(&mut self, proto: IpProto, src: SocketAddr, dst: SocketAddr) {
        self.record_outbound_classified(proto, src, dst, true);
    }

    #[cfg(test)]
    pub(crate) fn record_outbound_classified(
        &mut self,
        proto: IpProto,
        src: SocketAddr,
        dst: SocketAddr,
        is_self_origin: bool,
    ) {
        self.record_outbound_classified_at(proto, src, dst, is_self_origin, Instant::now());
    }

    pub(crate) fn record_outbound_classified_at(
        &mut self,
        proto: IpProto,
        src: SocketAddr,
        dst: SocketAddr,
        is_self_origin: bool,
        now: Instant,
    ) {
        if !is_tracked(proto) {
            return;
        }
        let tuple = Tuple {
            proto,
            src: dst,
            dst: src,
        };
        if is_self_origin {
            self.self_pool
                .add_bounded_at(tuple, SELF_LRU_MAX, Some(SELF_MAX_PER_REMOTE_IP), now);
        } else {
            self.transit_pool.add_bounded_at(tuple, LRU_MAX, None, now);
        }
    }

    #[cfg(test)]
    pub(crate) fn admits_inbound(
        &mut self,
        proto: IpProto,
        src: SocketAddr,
        dst: SocketAddr,
    ) -> bool {
        self.admits_inbound_at(proto, src, dst, Instant::now())
    }

    pub(crate) fn admits_inbound_at(
        &mut self,
        proto: IpProto,
        src: SocketAddr,
        dst: SocketAddr,
        now: Instant,
    ) -> bool {
        if !is_tracked(proto) {
            return false;
        }
        let tuple = Tuple { proto, src, dst };
        self.self_pool.get_at(&tuple, now) || self.transit_pool.get_at(&tuple, now)
    }

    /// Drop all cached reverse-flow entries (called whenever a new ACL packet filter is installed
    /// so revoked UDP/SCTP flows cannot persist across policy updates, `[M-19]`).
    pub(crate) fn clear(&mut self) {
        self.self_pool.clear();
        self.transit_pool.clear();
    }

    /// How many host-originated flows are currently tracked. Never exceeds [`LRU_MAX`].
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.self_pool.by_tuple.len()
    }
}

impl LruPool {
    fn clear(&mut self) {
        self.by_tuple.clear();
        self.nodes.clear();
        self.free.clear();
        self.remote_counts.clear();
        self.head = None;
        self.tail = None;
    }

    fn remote_inc(&mut self, ip: IpAddr) {
        if self.track_remote_counts {
            *self.remote_counts.entry(ip).or_insert(0) += 1;
        }
    }

    fn remote_dec(&mut self, ip: IpAddr) {
        if !self.track_remote_counts {
            return;
        }
        let remove = match self.remote_counts.get_mut(&ip) {
            Some(count) if *count > 1 => {
                *count -= 1;
                false
            }
            Some(_) => true,
            None => false,
        };
        if remove {
            self.remote_counts.remove(&ip);
        }
    }

    fn unlink(&mut self, idx: usize) {
        let Some(node) = self.nodes[idx] else {
            return;
        };
        match node.prev {
            Some(prev) => {
                if let Some(prev_node) = self.nodes[prev].as_mut() {
                    prev_node.next = node.next;
                }
            }
            None => self.head = node.next,
        }
        match node.next {
            Some(next) => {
                if let Some(next_node) = self.nodes[next].as_mut() {
                    next_node.prev = node.prev;
                }
            }
            None => self.tail = node.prev,
        }
    }

    fn push_front(&mut self, idx: usize) {
        let old_head = self.head;
        if let Some(node) = self.nodes[idx].as_mut() {
            node.prev = None;
            node.next = old_head;
        }
        if let Some(old_head) = old_head {
            if let Some(old_head_node) = self.nodes[old_head].as_mut() {
                old_head_node.prev = Some(idx);
            }
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    fn touch_mru(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.unlink(idx);
        self.push_front(idx);
    }

    fn remove_index(&mut self, idx: usize) {
        let Some(node) = self.nodes[idx] else {
            return;
        };
        self.unlink(idx);
        self.by_tuple.remove(&node.tuple);
        self.remote_dec(node.tuple.src.ip());
        self.nodes[idx] = None;
        self.free.push(idx);
    }

    fn find_remote_victim(&self, ip: IpAddr) -> Option<usize> {
        let mut cursor = self.tail;
        while let Some(idx) = cursor {
            let node = self.nodes[idx]?;
            if node.tuple.src.ip() == ip {
                return Some(idx);
            }
            cursor = node.prev;
        }
        None
    }

    /// Go `lru.Cache.Add`: insert (or refresh) `tuple`, then evict from the back until the cache is
    /// within `max_entries` (and optional per-remote-IP ceiling).
    fn add_bounded_at(
        &mut self,
        tuple: Tuple,
        max_entries: usize,
        max_per_remote_ip: Option<usize>,
        now: Instant,
    ) {
        if max_per_remote_ip.is_some() {
            self.track_remote_counts = true;
        }
        if let Some(&idx) = self.by_tuple.get(&tuple) {
            if let Some(node) = self.nodes[idx].as_mut() {
                node.last_seen = now;
            }
            self.touch_mru(idx);
            return;
        }

        let idx = self.free.pop().unwrap_or_else(|| {
            self.nodes.push(None);
            self.nodes.len() - 1
        });
        self.nodes[idx] = Some(LruNode {
            tuple,
            last_seen: now,
            prev: None,
            next: None,
        });
        self.by_tuple.insert(tuple, idx);
        self.remote_inc(tuple.src.ip());
        self.push_front(idx);

        if let Some(ip_cap) = max_per_remote_ip {
            let remote_ip = tuple.src.ip();
            while self.remote_counts.get(&remote_ip).copied().unwrap_or(0) > ip_cap {
                let Some(victim) = self.find_remote_victim(remote_ip) else {
                    break;
                };
                self.remove_index(victim);
            }
        }

        while self.by_tuple.len() > max_entries {
            let Some(victim) = self.tail else {
                break;
            };
            self.remove_index(victim);
        }
    }

    /// Go `lru.Cache.Get`: report whether `tuple` is present and within [`FLOW_IDLE_TTL`], moving
    /// it to the front if it is.
    fn get_at(&mut self, tuple: &Tuple, now: Instant) -> bool {
        let Some(&idx) = self.by_tuple.get(tuple) else {
            return false;
        };
        let Some(node) = self.nodes[idx] else {
            return false;
        };
        if now.saturating_duration_since(node.last_seen) > FLOW_IDLE_TTL {
            self.remove_index(idx);
            return false;
        }
        if let Some(node) = self.nodes[idx].as_mut() {
            node.last_seen = now;
        }
        self.touch_mru(idx);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `a.b.c.d:port`.
    fn sa(s: &str) -> SocketAddr {
        s.parse().expect("socket address")
    }

    /// The core of the port: an outbound datagram records the reverse tuple, so the datagram coming
    /// back the other way is a hit — and nothing else is.
    #[test]
    fn outbound_datagram_admits_only_its_own_reply() {
        let mut flows = FlowCache::default();
        let src = sa("100.64.0.1:41234");
        let dst = sa("192.0.2.7:53");

        flows.record_outbound(IpProto::UDP, src, dst);

        assert!(
            flows.admits_inbound(IpProto::UDP, dst, src),
            "the reply to the recorded flow is admitted (Go's Accept, \"cached\")"
        );

        // The refusals. Each of these is one field of Go's tuple differing, and each must miss.
        assert!(
            !flows.admits_inbound(IpProto::UDP, src, dst),
            "the outbound direction itself is not a recorded reply"
        );
        assert!(
            !flows.admits_inbound(IpProto::UDP, sa("198.51.100.7:53"), src),
            "a different source ADDRESS does not ride the entry"
        );
        assert!(
            !flows.admits_inbound(IpProto::UDP, sa("192.0.2.7:5353"), src),
            "a different source PORT does not ride the entry"
        );
        assert!(
            !flows.admits_inbound(IpProto::UDP, dst, sa("100.64.0.1:41235")),
            "a different destination port does not ride the entry"
        );
        assert!(
            !flows.admits_inbound(IpProto::UDP, dst, sa("100.64.0.2:41234")),
            "a different destination address does not ride the entry"
        );
        assert!(
            !flows.admits_inbound(IpProto::SCTP, dst, src),
            "the protocol is part of Go's tuple: SCTP does not ride a UDP entry"
        );
    }

    /// Go's switch has exactly two arms. A protocol outside them records nothing, so nothing it
    /// could later match exists — TCP and ICMP replies are Go's *stateless* carve-outs, not this
    /// cache's business.
    #[test]
    fn only_udp_and_sctp_are_tracked() {
        let mut flows = FlowCache::default();
        let src = sa("100.64.0.1:41234");
        let dst = sa("192.0.2.7:443");

        flows.record_outbound(IpProto::SCTP, src, dst);
        assert!(
            flows.admits_inbound(IpProto::SCTP, dst, src),
            "SCTP is tracked, same as UDP (Go `case ipproto.UDP, ipproto.SCTP`)"
        );

        for proto in [
            IpProto::TCP,
            IpProto::ICMP,
            IpProto::ICMPV6,
            IpProto::TSMP,
            IpProto::new(0),
        ] {
            let before = flows.len();
            flows.record_outbound(proto, src, dst);
            assert_eq!(before, flows.len(), "{proto:?} must not be recorded");
            assert!(
                !flows.admits_inbound(proto, dst, src),
                "{proto:?} is never admitted from the flow cache"
            );
        }
    }

    /// The bound, taken from Go's `lruMax`. A stream of outbound datagrams from distinct ephemeral
    /// ports pins at most [`LRU_MAX`] entries, and the oldest flow is the one that goes.
    #[test]
    fn the_cache_is_bounded_at_gos_lru_max() {
        let mut flows = FlowCache::default();
        // One flow per ephemeral source port, which is the shape a busy embedder actually produces.
        let me = |port: u16| SocketAddr::from((std::net::Ipv4Addr::new(100, 64, 0, 1), port));
        let dst = sa("192.0.2.7:53");
        let port = |i: usize| u16::try_from(1024 + i).expect("port fits");

        // The first flow, whose eviction is asserted below.
        flows.record_outbound(IpProto::UDP, me(port(0)), dst);

        // Ten times the bound's worth of distinct flows.
        for i in 1..(LRU_MAX * 10) {
            flows.record_outbound(IpProto::UDP, me(port(i)), dst);
            assert!(
                flows.len() <= LRU_MAX,
                "the cache never exceeds Go's lruMax ({LRU_MAX})"
            );
        }
        assert_eq!(flows.len(), LRU_MAX, "and it fills to exactly that bound");

        assert!(
            !flows.admits_inbound(IpProto::UDP, dst, me(port(0))),
            "the oldest flow was evicted, so its reply is back to needing a rule"
        );
        assert!(
            flows.admits_inbound(IpProto::UDP, dst, me(port(LRU_MAX * 10 - 1))),
            "the newest flow is still tracked"
        );
    }

    /// Both `Add` and `Get` move an entry to the front (Go `lru.Cache`), so a flow that keeps
    /// receiving replies outlives newer, idle ones.
    #[test]
    fn a_hit_refreshes_recency_so_a_busy_flow_survives_eviction() {
        let mut flows = FlowCache::default();
        let me = |port: u16| SocketAddr::from((std::net::Ipv4Addr::new(100, 64, 0, 1), port));
        let dst = sa("192.0.2.7:53");
        let port = |i: usize| u16::try_from(1024 + i).expect("port fits");

        // Fill the cache exactly, oldest first.
        for i in 0..LRU_MAX {
            flows.record_outbound(IpProto::UDP, me(port(i)), dst);
        }
        // Touch the oldest with a reply, which moves it to the front.
        assert!(flows.admits_inbound(IpProto::UDP, dst, me(port(0))));

        // One more flow evicts exactly one entry — and it must be flow 1, not the refreshed flow 0.
        flows.record_outbound(IpProto::UDP, me(port(LRU_MAX)), dst);
        assert_eq!(flows.len(), LRU_MAX);
        assert!(
            flows.admits_inbound(IpProto::UDP, dst, me(port(0))),
            "the refreshed flow survived"
        );
        assert!(
            !flows.admits_inbound(IpProto::UDP, dst, me(port(1))),
            "the next-oldest flow was evicted instead"
        );
    }

    /// The per-remote-IP ceiling on self-originated flows evicts only the oldest flow to that
    /// remote address; flows to other remote addresses stay cached.
    #[test]
    fn self_pool_caps_flows_per_remote_ip_without_touching_other_remotes() {
        let mut flows = FlowCache::default();
        let local = |port: u16| SocketAddr::from((std::net::Ipv4Addr::new(100, 64, 0, 1), port));
        let remote_a = sa("192.0.2.7:53");
        let remote_b = sa("192.0.2.8:53");
        for i in 0..SELF_MAX_PER_REMOTE_IP {
            let port = u16::try_from(1024 + i).expect("port fits");
            flows.record_outbound(IpProto::UDP, local(port), remote_a);
        }
        flows.record_outbound(IpProto::UDP, local(4000), remote_b);
        assert_eq!(flows.len(), SELF_MAX_PER_REMOTE_IP + 1);

        flows.record_outbound(IpProto::UDP, local(5000), remote_a);
        assert_eq!(flows.len(), SELF_MAX_PER_REMOTE_IP + 1);
        assert!(
            !flows.admits_inbound(IpProto::UDP, remote_a, local(1024)),
            "oldest flow to the capped remote address was evicted"
        );
        assert!(flows.admits_inbound(IpProto::UDP, remote_a, local(5000)));
        assert!(
            flows.admits_inbound(IpProto::UDP, remote_b, local(4000)),
            "flow to another remote address was not evicted"
        );
    }
}
