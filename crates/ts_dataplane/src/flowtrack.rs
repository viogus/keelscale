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
    collections::{BTreeMap, HashMap},
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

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
    /// The tracked flows, each mapped to `(recency_stamp, last_seen)`.
    by_tuple: HashMap<Tuple, (u64, Instant)>,
    /// The same flows indexed by that stamp, so the least-recently-used one is the first entry.
    by_recency: BTreeMap<u64, Tuple>,
    /// The next recency stamp to hand out. Monotonic; one increment per insert or hit.
    next_stamp: u64,
    /// Per-remote-IP entry counts, maintained only for pools with a per-IP cap. Avoids scanning
    /// the whole tuple map on every outbound datagram.
    remote_counts: HashMap<IpAddr, usize>,
    track_remote_counts: bool,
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

    pub(crate) fn record_outbound_classified(
        &mut self,
        proto: IpProto,
        src: SocketAddr,
        dst: SocketAddr,
        is_self_origin: bool,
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
                .add_bounded(tuple, SELF_LRU_MAX, Some(SELF_MAX_PER_REMOTE_IP));
        } else {
            self.transit_pool.add_bounded(tuple, LRU_MAX, None);
        }
    }

    pub(crate) fn admits_inbound(
        &mut self,
        proto: IpProto,
        src: SocketAddr,
        dst: SocketAddr,
    ) -> bool {
        if !is_tracked(proto) {
            return false;
        }
        let tuple = Tuple { proto, src, dst };
        self.self_pool.get(&tuple) || self.transit_pool.get(&tuple)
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
        self.by_recency.clear();
        self.remote_counts.clear();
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

    fn remove_entry(&mut self, tuple: Tuple, stamp: u64) {
        self.by_tuple.remove(&tuple);
        self.by_recency.remove(&stamp);
        self.remote_dec(tuple.src.ip());
    }

    /// The next recency stamp.
    fn bump(&mut self) -> u64 {
        let stamp = self.next_stamp;
        self.next_stamp += 1;
        stamp
    }

    /// Go `lru.Cache.Add`: insert (or refresh) `tuple`, then evict from the back until the cache is
    /// within `max_entries` (and optional per-remote-IP ceiling).
    fn add_bounded(&mut self, tuple: Tuple, max_entries: usize, max_per_remote_ip: Option<usize>) {
        if max_per_remote_ip.is_some() {
            self.track_remote_counts = true;
        }
        let now = Instant::now();
        let stamp = self.bump();
        if let Some((previous, _)) = self.by_tuple.insert(tuple, (stamp, now)) {
            self.by_recency.remove(&previous);
        } else {
            self.remote_inc(tuple.src.ip());
        }
        self.by_recency.insert(stamp, tuple);

        if let Some(ip_cap) = max_per_remote_ip {
            let remote_ip = tuple.src.ip();
            while self.remote_counts.get(&remote_ip).copied().unwrap_or(0) > ip_cap {
                let victim = self
                    .by_recency
                    .iter()
                    .find(|(_, t)| t.src.ip() == remote_ip)
                    .map(|(&s, &t)| (s, t));
                let Some((victim_stamp, victim_tuple)) = victim else {
                    break;
                };
                self.remove_entry(victim_tuple, victim_stamp);
            }
        }

        while self.by_tuple.len() > max_entries {
            let Some((_, evicted)) = self.by_recency.pop_first() else {
                break;
            };
            self.by_tuple.remove(&evicted);
            self.remote_dec(evicted.src.ip());
        }
    }

    /// Go `lru.Cache.Get`: report whether `tuple` is present and within [`FLOW_IDLE_TTL`], moving
    /// it to the front if it is.
    fn get(&mut self, tuple: &Tuple) -> bool {
        let Some(&(previous, last_seen)) = self.by_tuple.get(tuple) else {
            return false;
        };
        let now = Instant::now();
        if now.saturating_duration_since(last_seen) > FLOW_IDLE_TTL {
            self.remove_entry(*tuple, previous);
            return false;
        }
        // The most-recently-touched flow is already at the front of the recency order; only
        // refresh its timestamp and avoid two tree operations on the common reply path.
        if previous.checked_add(1) == Some(self.next_stamp) {
            if let Some(entry) = self.by_tuple.get_mut(tuple) {
                entry.1 = now;
            }
            return true;
        }
        let stamp = self.bump();
        self.by_tuple.insert(*tuple, (stamp, now));
        self.by_recency.remove(&previous);
        self.by_recency.insert(stamp, *tuple);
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
