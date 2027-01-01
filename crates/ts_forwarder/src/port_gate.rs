//! Ingress port gate for all-port forwarding: hold the first packets to a cold port until its
//! listener exists, instead of losing them.
//!
//! smoltcp answers a SYN to a port with no listener with an RST (and an unmatched UDP datagram
//! with ICMP port-unreachable) inside its ingress loop, so a per-port listener must exist
//! *before* the netstack sees the flow's first packet. The raw-socket observer in `all_port`
//! learns the port only after the netstack has swallowed that packet, so every new destination
//! port costs the client a SYN retransmit (~1 s) or a lost DNS query / QUIC Initial, and the
//! observer copies every inbound packet to do it.
//!
//! [`PortGate`] sits in front of the forwarder netstack's ingress queue instead. Packets to an
//! open port pass straight through; a connection-initiating packet (TCP SYN, or any UDP datagram)
//! to a closed port is held and the manager is asked to open the port. Once the listener is
//! registered the held packets are released in order, ahead of anything that arrives later, and
//! the port is open. Nothing is copied on the hot path and no raw socket is needed.
//!
//! Everything else passes unchanged: non-IPv4 packets, IPv4 fragments (smoltcp reassembles them;
//! a fragmented *first* datagram to a cold UDP port is the one case still answered with
//! port-unreachable), and non-SYN TCP to a closed port (smoltcp RSTs it, which is correct for a
//! flow this netstack doesn't know).
//!
//! The gate never dials anything and does not classify routes; every flow still goes through the
//! per-port listener's classify → [`RealDialer`](crate::RealDialer) chokepoint.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use ts_netstack_smoltcp::{
    WakingPipeSender,
    netcore::smoltcp::wire::{IpProtocol, Ipv4Packet, TcpPacket, UdpPacket},
};

/// Transport protocol of a gated port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Proto {
    Tcp,
    Udp,
}

/// Map a client source IPv4 to its quota bucket: `/32` for CGNAT (`100.64.0.0/10`) and loopback
/// (`127.0.0.0/8`), `/24` for all other IPv4 subnets.
pub(crate) fn src_quota_key(ip: core::net::Ipv4Addr) -> core::net::Ipv4Addr {
    let oct = ip.octets();
    if (oct[0] == 100 && (oct[1] & 0xc0) == 64) || oct[0] == 127 {
        ip
    } else {
        core::net::Ipv4Addr::new(oct[0], oct[1], oct[2], 0)
    }
}

/// Default per-source concurrent flow cap shared across all ports of an all-port manager.
pub(crate) const MAX_FLOWS_PER_SRC: usize = 256;

/// Shared per-source concurrent flow limiter across TCP and UDP all-port forwarders.
pub(crate) struct PerSrcFlowLimiter {
    counts: Mutex<HashMap<core::net::Ipv4Addr, usize>>,
    max_per_src: usize,
}

impl PerSrcFlowLimiter {
    pub(crate) fn new(max_per_src: usize) -> Self {
        Self {
            counts: Mutex::new(HashMap::new()),
            max_per_src,
        }
    }

    pub(crate) fn try_acquire(self: &Arc<Self>, src: core::net::IpAddr) -> Option<SrcFlowGuard> {
        let core::net::IpAddr::V4(v4) = src else {
            return None;
        };
        let key = src_quota_key(v4);
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let cur = counts.get(&key).copied().unwrap_or(0);
        if cur >= self.max_per_src {
            return None;
        }
        counts.insert(key, cur + 1);
        Some(SrcFlowGuard {
            limiter: Arc::clone(self),
            key,
        })
    }
}

/// RAII permit releasing a source quota slot on drop.
pub(crate) struct SrcFlowGuard {
    limiter: Arc<PerSrcFlowLimiter>,
    key: core::net::Ipv4Addr,
}

impl Drop for SrcFlowGuard {
    fn drop(&mut self) {
        let mut counts = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(cnt) = counts.get_mut(&self.key) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                counts.remove(&self.key);
            }
        }
    }
}

/// Max packets held for one port while its listener is being opened. A browser opening a page
/// sends a handful of parallel SYNs to the same cold port; far more than this is a flood.
const MAX_HELD_PER_PORT: usize = 32;

/// Max bytes held across all opening ports. Bounds what a port sweep can pin in the gate.
const MAX_HELD_BYTES: usize = 1 << 20;

/// Max bytes held in the gate on behalf of a single `/32` CGNAT or `/24` IPv4 source bucket (`256 KiB`),
/// preventing one peer from exhausting the shared `1 MiB` [`MAX_HELD_BYTES`] across shards.
const MAX_HELD_BYTES_PER_SRC: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Closed,
    /// A listener is being started; initiating packets are held.
    Opening,
    /// The listener is registered; everything passes.
    Open,
    /// The listener is being torn down (idle reap or open timeout); initiating packets are held
    /// and re-open the port once teardown completes.
    Closing,
}

#[derive(Clone, Copy)]
struct Slot {
    state: State,
    /// Listener generation this slot's state refers to. Every open bumps it, so events from an
    /// earlier listener on the same port are recognized as stale and ignored.
    generation: u32,
    /// Last packet seen for this port (or when it started opening), in seconds since the epoch.
    last: u32,
    /// Client source IPv4 that opened this port slot (for per-source active-port quota accounting).
    owner_src: Option<core::net::Ipv4Addr>,
}

/// Compact sparse port-state table: an `8 KiB` bitset (`[u64; 1024]`, 1 bit per port) for O(1)
/// non-`Closed` fast checks paired with a sparse `HashMap<u16, Slot>` holding only non-`Closed`
/// ports (bounded by `max_active`).
///
/// Invariant: bit `port` in `bitset` is set iff `slots.contains_key(&port)`, and every entry in
/// `slots` has `slot.state != State::Closed`.
struct PortTable {
    bitset: Box<[u64; 1024]>,
    slots: HashMap<u16, Slot>,
}

impl PortTable {
    fn new() -> Self {
        Self {
            bitset: Box::new([0u64; 1024]),
            slots: HashMap::new(),
        }
    }

    #[inline]
    fn contains(&self, port: u16) -> bool {
        (self.bitset[(port >> 6) as usize] & (1u64 << (port & 63))) != 0
    }

    #[inline]
    fn get(&self, port: u16) -> Option<&Slot> {
        if !self.contains(port) {
            return None;
        }
        self.slots.get(&port)
    }

    #[inline]
    fn get_mut(&mut self, port: u16) -> Option<&mut Slot> {
        if !self.contains(port) {
            return None;
        }
        self.slots.get_mut(&port)
    }

    #[inline]
    fn state(&self, port: u16) -> State {
        self.get(port).map_or(State::Closed, |s| s.state)
    }

    #[inline]
    fn insert(&mut self, port: u16, slot: Slot) {
        debug_assert_ne!(slot.state, State::Closed);
        if slot.state == State::Closed {
            self.remove(port);
            return;
        }
        self.bitset[(port >> 6) as usize] |= 1u64 << (port & 63);
        self.slots.insert(port, slot);
    }

    #[inline]
    fn remove(&mut self, port: u16) -> Option<Slot> {
        self.bitset[(port >> 6) as usize] &= !(1u64 << (port & 63));
        self.slots.remove(&port)
    }

    #[inline]
    fn iter(&self) -> impl Iterator<Item = (&u16, &Slot)> {
        self.slots.iter()
    }

    #[inline]
    fn iter_mut(&mut self) -> impl Iterator<Item = (&u16, &mut Slot)> {
        self.slots.iter_mut()
    }

    #[cfg(test)]
    fn assert_invariants(&self) {
        let mut set_bits = 0usize;
        for port in 0..=u16::MAX {
            let bit = self.contains(port);
            let in_map = self.slots.contains_key(&port);
            assert_eq!(
                bit, in_map,
                "PortTable invariant violated at port {port}: bit={bit}, in_map={in_map}"
            );
            if bit {
                set_bits += 1;
            }
        }
        assert_eq!(set_bits, self.slots.len());
        for (&port, slot) in &self.slots {
            assert_ne!(
                slot.state,
                State::Closed,
                "Closed slot must not remain in sparse PortTable map (port={port})"
            );
        }
    }
}

/// One port's listener generation: what the manager is asked to open and reports back about.
pub(crate) type PortRef = (Proto, u16, u32);

/// One held packet tagged with its originating IPv4 source address.
type HeldPacket = (core::net::Ipv4Addr, Vec<u8>);

#[derive(Clone, Copy)]
struct FragEntry {
    key: (core::net::Ipv4Addr, core::net::Ipv4Addr, u16, IpProtocol),
    src_key: core::net::Ipv4Addr,
    port: u16,
    seen_at: u32,
}

struct PortBudgetState {
    /// Materialized `(shard, proto, port)` listener count across all shards (`<= max_active`).
    active: usize,
    max_active: usize,
    /// Materialized `(shard, Udp, port)` listener count across all shards (`<= max_active_udp`).
    active_udp: usize,
    max_active_udp: usize,
    max_held_bytes: usize,
    max_held_bytes_per_src: usize,
    held_bytes: usize,
    held_bytes_by_src: HashMap<core::net::Ipv4Addr, usize>,
    /// Refcount (`>= 1`) of how many shards currently hold `(proto, port)` open for `src_key`.
    /// `active_by_src` / `active_udp_by_src` count distinct `(proto, port)` keys per `src_key` so
    /// multi-core sharding never shrinks a client's `256` TCP / `64` UDP distinct-port allowance,
    /// while `materialized_by_src` / `materialized_udp_by_src` cap a single source at `50%` of
    /// `MAX_PORTS` / `MAX_UDP_PORTS` (`512` TCP / `128` UDP) so one multi-shard peer can never
    /// exhaust the global listener pool and lock out other tailnet peers (`[R2-I1]`).
    src_port_refs: HashMap<(core::net::Ipv4Addr, Proto, u16), usize>,
    active_by_src: HashMap<core::net::Ipv4Addr, usize>,
    active_udp_by_src: HashMap<core::net::Ipv4Addr, usize>,
    materialized_by_src: HashMap<core::net::Ipv4Addr, usize>,
    materialized_udp_by_src: HashMap<core::net::Ipv4Addr, usize>,
}

impl PortBudgetState {
    fn new(max_active: usize) -> Self {
        Self {
            active: 0,
            max_active,
            active_udp: 0,
            max_active_udp: max_active.min(crate::all_port::MAX_UDP_PORTS),
            max_held_bytes: MAX_HELD_BYTES,
            max_held_bytes_per_src: MAX_HELD_BYTES.min(MAX_HELD_BYTES_PER_SRC),
            held_bytes: 0,
            held_bytes_by_src: HashMap::new(),
            src_port_refs: HashMap::new(),
            active_by_src: HashMap::new(),
            active_udp_by_src: HashMap::new(),
            materialized_by_src: HashMap::new(),
            materialized_udp_by_src: HashMap::new(),
        }
    }

    fn per_src_caps(&self) -> (usize, usize) {
        const MAX_ACTIVE_PORTS_PER_SRC: usize = 256;
        (
            self.max_active.min(MAX_ACTIVE_PORTS_PER_SRC),
            self.max_active_udp
                .min(crate::all_port::MAX_UDP_PORTS_PER_SRC),
        )
    }

    fn per_src_materialized_caps(&self) -> (usize, usize) {
        const MAX_MATERIALIZED_PORTS_PER_SRC: usize = 512;
        const MAX_MATERIALIZED_UDP_PORTS_PER_SRC: usize = 128;
        (
            self.max_active.min(MAX_MATERIALIZED_PORTS_PER_SRC),
            self.max_active_udp.min(MAX_MATERIALIZED_UDP_PORTS_PER_SRC),
        )
    }

    fn within_materialized_src_cap(&self, proto: Proto, src_key: core::net::Ipv4Addr) -> bool {
        let (mat_cap, udp_mat_cap) = self.per_src_materialized_caps();
        if self
            .materialized_by_src
            .get(&src_key)
            .copied()
            .unwrap_or(0)
            >= mat_cap
        {
            return false;
        }
        if proto == Proto::Udp
            && self
                .materialized_udp_by_src
                .get(&src_key)
                .copied()
                .unwrap_or(0)
                >= udp_mat_cap
        {
            return false;
        }
        true
    }

    fn src_below_cap(&self, proto: Proto, src_key: core::net::Ipv4Addr) -> bool {
        if !self.within_materialized_src_cap(proto, src_key) {
            return false;
        }
        let (per_src_cap, udp_per_src_cap) = self.per_src_caps();
        if self.active_by_src.get(&src_key).copied().unwrap_or(0) >= per_src_cap {
            return false;
        }
        if proto == Proto::Udp
            && self.active_udp_by_src.get(&src_key).copied().unwrap_or(0) >= udp_per_src_cap
        {
            return false;
        }
        true
    }

    fn can_admit_src(&self, proto: Proto, port: u16, src_key: core::net::Ipv4Addr) -> bool {
        if !self.within_materialized_src_cap(proto, src_key) {
            return false;
        }
        if self.src_port_refs.contains_key(&(src_key, proto, port)) {
            return true;
        }
        self.src_below_cap(proto, src_key)
    }

    fn acquire_src(&mut self, proto: Proto, port: u16, src_key: core::net::Ipv4Addr) {
        *self.materialized_by_src.entry(src_key).or_insert(0) += 1;
        if proto == Proto::Udp {
            *self.materialized_udp_by_src.entry(src_key).or_insert(0) += 1;
        }
        let refs = self.src_port_refs.entry((src_key, proto, port)).or_insert(0);
        if *refs == 0 {
            *self.active_by_src.entry(src_key).or_insert(0) += 1;
            if proto == Proto::Udp {
                *self.active_udp_by_src.entry(src_key).or_insert(0) += 1;
            }
        }
        *refs += 1;
    }

    fn release_src(&mut self, proto: Proto, port: u16, src: core::net::Ipv4Addr) {
        let (had_ref, became_zero) = if let Some(refs) = self.src_port_refs.get_mut(&(src, proto, port)) {
            *refs = refs.saturating_sub(1);
            if *refs == 0 {
                self.src_port_refs.remove(&(src, proto, port));
                (true, true)
            } else {
                (true, false)
            }
        } else {
            (false, false)
        };
        if had_ref {
            if let Some(cnt) = self.materialized_by_src.get_mut(&src) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    self.materialized_by_src.remove(&src);
                }
            }
            if proto == Proto::Udp
                && let Some(cnt) = self.materialized_udp_by_src.get_mut(&src)
            {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    self.materialized_udp_by_src.remove(&src);
                }
            }
        }
        if became_zero {
            if let Some(cnt) = self.active_by_src.get_mut(&src) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    self.active_by_src.remove(&src);
                }
            }
            if proto == Proto::Udp
                && let Some(cnt) = self.active_udp_by_src.get_mut(&src)
            {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    self.active_udp_by_src.remove(&src);
                }
            }
        }
    }

    fn release_port(&mut self, proto: Proto, port: u16, owner_src: Option<core::net::Ipv4Addr>) {
        self.active = self.active.saturating_sub(1);
        if proto == Proto::Udp {
            self.active_udp = self.active_udp.saturating_sub(1);
        }
        if let Some(src) = owner_src {
            self.release_src(proto, port, src);
        }
    }

    fn can_charge_held(&self, src_key: core::net::Ipv4Addr, len: usize) -> bool {
        self.held_bytes.saturating_add(len) <= self.max_held_bytes
            && self
                .held_bytes_by_src
                .get(&src_key)
                .copied()
                .unwrap_or(0)
                .saturating_add(len)
                <= self.max_held_bytes_per_src
    }

    fn charge_held(&mut self, src_key: core::net::Ipv4Addr, len: usize) {
        if len > 0 {
            self.held_bytes += len;
            *self.held_bytes_by_src.entry(src_key).or_insert(0) += len;
        }
    }

    fn release_held_packet(&mut self, src_key: core::net::Ipv4Addr, len: usize) {
        if len > 0 {
            self.held_bytes = self.held_bytes.saturating_sub(len);
            if let Some(cnt) = self.held_bytes_by_src.get_mut(&src_key) {
                *cnt = cnt.saturating_sub(len);
                if *cnt == 0 {
                    self.held_bytes_by_src.remove(&src_key);
                }
            }
        }
    }
}

/// Process-wide active-port and held-packet budget shared across sharded [`PortGate`]s so
/// multi-core sharding never multiplies `MAX_PORTS`, `MAX_UDP_PORTS`, per-source port caps,
/// or `MAX_HELD_BYTES`.
#[derive(Clone)]
pub struct SharedPortBudget {
    inner: Arc<Mutex<PortBudgetState>>,
}

impl SharedPortBudget {
    /// Construct a shared port budget allowing up to `max_active` active ports globally.
    pub fn new(max_active: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(PortBudgetState::new(max_active))),
        }
    }

    #[cfg(test)]
    pub(crate) fn new_with_max_held(max_active: usize, max_held_bytes: usize) -> Self {
        let mut state = PortBudgetState::new(max_active);
        state.max_held_bytes = max_held_bytes;
        state.max_held_bytes_per_src = max_held_bytes.min(MAX_HELD_BYTES_PER_SRC);
        Self {
            inner: Arc::new(Mutex::new(state)),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PortBudgetState> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Try to reserve 1 active port slot for `(proto, port, src_key)` in the global budget.
    pub(crate) fn try_acquire_port(
        &self,
        proto: Proto,
        port: u16,
        src_key: core::net::Ipv4Addr,
    ) -> bool {
        let mut b = self.lock();
        if b.active >= b.max_active || !b.can_admit_src(proto, port, src_key) {
            return false;
        }
        if proto == Proto::Udp && b.active_udp >= b.max_active_udp {
            return false;
        }
        b.active += 1;
        if proto == Proto::Udp {
            b.active_udp += 1;
        }
        b.acquire_src(proto, port, src_key);
        true
    }

    /// Release 1 active port slot previously reserved via [`Self::try_acquire_port`].
    pub(crate) fn release_port(
        &self,
        proto: Proto,
        port: u16,
        owner_src: Option<core::net::Ipv4Addr>,
    ) {
        self.lock().release_port(proto, port, owner_src);
    }
}

struct Inner {
    ingress: WakingPipeSender,
    batch_ingress: bool,
    epoch: Instant,
    tcp: PortTable,
    udp: PortTable,
    held: HashMap<(Proto, u16), Vec<HeldPacket>>,
    local_held_bytes: usize,
    budget: SharedPortBudget,
    frags: std::collections::VecDeque<FragEntry>,
    next_generation: u32,
    refuses_exit_dsts: bool,
    redirects_exit_dns: bool,
    refuses_exit_udp: bool,
    open_requests: tokio::sync::mpsc::UnboundedSender<PortRef>,
    routes: Option<tokio::sync::watch::Receiver<crate::class::RouteTable>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        let mut b = self.budget.lock();
        for (_, pkts) in core::mem::take(&mut self.held) {
            for (src, pkt) in pkts {
                b.release_held_packet(src, pkt.len());
            }
        }
        self.local_held_bytes = 0;
        for (&port, slot) in self.tcp.iter() {
            b.release_port(Proto::Tcp, port, slot.owner_src);
        }
        for (&port, slot) in self.udp.iter() {
            b.release_port(Proto::Udp, port, slot.owner_src);
        }
    }
}

/// What the gate did with a packet.
#[derive(Debug, PartialEq, Eq)]
pub enum Admit {
    /// Handed to the netstack's ingress queue.
    Passed,
    /// Held until its port's listener is up.
    Held,
    /// Dropped: the ingress queue was full, or the hold budget / active-port cap was reached.
    Dropped,
}

type AdmissionCallback<'a> = &'a dyn Fn(&[u8]) -> bool;

/// Ingress gate in front of an all-port forwarder netstack. See the module docs.
///
/// Cheap to clone; all clones share one state.
#[derive(Clone)]
pub struct PortGate {
    inner: Arc<Mutex<Inner>>,
}

/// The manager side of a [`PortGate`]: open requests to serve.
pub(crate) struct OpenRequests(pub(crate) tokio::sync::mpsc::UnboundedReceiver<PortRef>);

impl PortGate {
    /// A gate feeding `ingress` (the forwarder netstack's ingress queue), allowing at most
    /// `max_active` ports (TCP and UDP together) to be opening, open or closing at once.
    #[cfg(test)]
    pub(crate) fn new(ingress: WakingPipeSender, max_active: usize) -> (Self, OpenRequests) {
        Self::new_with_budget(ingress, SharedPortBudget::new(max_active))
    }

    /// Construct a [`PortGate`] sharing a process-wide [`SharedPortBudget`] across shards.
    pub(crate) fn new_with_budget(
        ingress: WakingPipeSender,
        budget: SharedPortBudget,
    ) -> (Self, OpenRequests) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let inner = Inner {
            ingress,
            batch_ingress: ts_netstack_smoltcp::netcore::experiment::rx_batch_enabled(),
            epoch: Instant::now(),
            tcp: PortTable::new(),
            udp: PortTable::new(),
            held: HashMap::new(),
            local_held_bytes: 0,
            budget,
            frags: std::collections::VecDeque::with_capacity(64),
            next_generation: 1,
            refuses_exit_dsts: false,
            redirects_exit_dns: false,
            refuses_exit_udp: false,
            open_requests: tx,
            routes: None,
        };
        (
            Self {
                inner: Arc::new(Mutex::new(inner)),
            },
            OpenRequests(rx),
        )
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn set_routes(
        &self,
        routes: tokio::sync::watch::Receiver<crate::class::RouteTable>,
    ) {
        self.lock().routes = Some(routes);
    }

    pub(crate) fn set_refuses_exit_dsts(&self, refuses: bool) {
        self.lock().refuses_exit_dsts = refuses;
    }

    pub(crate) fn set_redirects_exit_dns(&self, redirects: bool) {
        self.lock().redirects_exit_dns = redirects;
    }

    pub(crate) fn set_refuses_exit_udp(&self, refuses: bool) {
        self.lock().refuses_exit_udp = refuses;
    }

    /// Offer one inbound packet to the forwarder netstack.
    pub fn ingress(&self, packet: &[u8]) -> Admit {
        self.ingress_impl(packet, None)
    }

    /// Apply the port gate, admitting passed packets through a nonblocking callback.
    /// Held packets retain their original release path and ordering under the gate lock.
    pub fn ingress_with(&self, packet: &[u8], admit: impl Fn(&[u8]) -> bool) -> Admit {
        self.ingress_impl(packet, Some(&admit))
    }

    fn ingress_impl(&self, packet: &[u8], admit: Option<AdmissionCallback<'_>>) -> Admit {
        let mut inner = self.lock();

        // Enforce route, metadata, and exit anti-leak checks on ALL IPv4 packets before
        // `classify` so fragments, port 0, and non-TCP/UDP protocols cannot bypass `PortGate`
        // into smoltcp's `any_ip` fragment assembler (`[M-11]`).
        if packet.first().map(|b| b >> 4) == Some(4) {
            let Ok(ip) = Ipv4Packet::new_checked(packet) else {
                return Admit::Dropped;
            };
            let src_ip = ip.src_addr();
            let dst_ip = ip.dst_addr();
            let proto_hdr = ip.next_header();
            let ip_id = ip.ident();
            let is_frag = ip.more_frags() || ip.frag_offset() != 0;
            let is_first_frag = ip.frag_offset() == 0;
            const FRAG_TTL_SECS: u32 = 5;
            const MAX_FRAG_ENTRIES: usize = 64;
            const MAX_FRAG_ENTRIES_PER_SRC: usize = 16;
            let frag_key = (src_ip, dst_ip, ip_id, proto_hdr);
            let opt_port =
                if is_first_frag && matches!(proto_hdr, IpProtocol::Tcp | IpProtocol::Udp) {
                    let payload = ip.payload();
                    if payload.len() < 4 {
                        return Admit::Dropped;
                    }
                    Some(u16::from_be_bytes([payload[2], payload[3]]))
                } else if is_frag {
                    let now_s = inner.now();
                    inner
                        .frags
                        .retain(|f| now_s.saturating_sub(f.seen_at) < FRAG_TTL_SECS);
                    inner
                        .frags
                        .iter()
                        .find_map(|f| (f.key == frag_key).then_some(f.port))
                } else {
                    None
                };
            if is_frag && !is_first_frag && opt_port.is_none() {
                return Admit::Dropped;
            }
            let check_sa = core::net::SocketAddr::new(
                core::net::IpAddr::V4(dst_ip),
                opt_port.filter(|&p| p != 0).unwrap_or(1),
            );
            if crate::dialer::is_forbidden_subnet_or_metadata_dst(check_sa) {
                return Admit::Dropped;
            }
            if let Some(rx) = inner.routes.as_ref() {
                if !matches!(proto_hdr, IpProtocol::Tcp | IpProtocol::Udp) || opt_port == Some(0) {
                    return Admit::Dropped;
                }
                match rx.borrow().classify(core::net::IpAddr::V4(dst_ip)) {
                    None => return Admit::Dropped,
                    Some(crate::FlowClass::ExitNode) => {
                        if inner.refuses_exit_dsts
                            || (proto_hdr == IpProtocol::Udp && inner.refuses_exit_udp)
                        {
                            return Admit::Dropped;
                        }
                        let allow_exit_dns = opt_port == Some(53)
                            && inner.redirects_exit_dns
                            && crate::dialer::is_unicast(core::net::IpAddr::V4(dst_ip));
                        if !allow_exit_dns && crate::dialer::exit_dst_is_forbidden(check_sa) {
                            return Admit::Dropped;
                        }
                    }
                    Some(_) => {}
                }
            }
            if is_frag {
                let Some(port) = opt_port.filter(|&p| p != 0) else {
                    return Admit::Dropped;
                };
                let proto = match proto_hdr {
                    IpProtocol::Tcp => Proto::Tcp,
                    IpProtocol::Udp => Proto::Udp,
                    _ => return Admit::Dropped,
                };
                if inner.table(proto).state(port) != State::Open {
                    return Admit::Dropped;
                }
                if is_first_frag {
                    let now_s = inner.now();
                    let frag_src_key = src_quota_key(src_ip);
                    inner
                        .frags
                        .retain(|f| now_s.saturating_sub(f.seen_at) < FRAG_TTL_SECS);
                    if let Some(existing) = inner.frags.iter_mut().find(|f| f.key == frag_key) {
                        existing.port = port;
                        existing.seen_at = now_s;
                    } else {
                        let src_cnt = inner
                            .frags
                            .iter()
                            .filter(|f| f.src_key == frag_src_key)
                            .count();
                        if src_cnt >= MAX_FRAG_ENTRIES_PER_SRC {
                            if let Some(pos) =
                                inner.frags.iter().position(|f| f.src_key == frag_src_key)
                            {
                                inner.frags.remove(pos);
                            }
                        } else if inner.frags.len() >= MAX_FRAG_ENTRIES {
                            inner.frags.pop_front();
                        }
                        inner.frags.push_back(FragEntry {
                            key: frag_key,
                            src_key: frag_src_key,
                            port,
                            seen_at: now_s,
                        });
                    }
                }
                return inner.pass(packet, admit);
            }
        } else if inner.routes.is_some() {
            return Admit::Dropped;
        }

        let Some((proto, port, initiating, src_ip, _dst_ip)) = classify(packet) else {
            return inner.pass(packet, admit);
        };
        let slot_state = inner.table(proto).state(port);
        match slot_state {
            State::Open => inner.pass(packet, admit),
            State::Opening if initiating => inner.hold(proto, port, src_quota_key(src_ip), packet),
            State::Closing if initiating => {
                let src_key = src_quota_key(src_ip);
                if !inner.budget.lock().src_below_cap(proto, src_key) {
                    return Admit::Dropped;
                }
                inner.hold(proto, port, src_key, packet)
            }
            State::Opening | State::Closing if !initiating => inner.pass(packet, admit),
            State::Closed if !initiating => inner.pass(packet, admit),
            _ => {
                if packet.len() > 16 * 1024 {
                    return Admit::Dropped;
                }
                let src_key = src_quota_key(src_ip);
                {
                    let mut b = inner.budget.lock();
                    if b.active >= b.max_active {
                        tracing::debug!(?proto, %port, "port gate: at max active ports; dropping");
                        return Admit::Dropped;
                    }
                    if !b.can_admit_src(proto, port, src_key) {
                        tracing::debug!(?proto, %port, %src_ip, "port gate: at per-src port cap; dropping");
                        return Admit::Dropped;
                    }
                    if proto == Proto::Udp && b.active_udp >= b.max_active_udp {
                        tracing::debug!(%port, "port gate: at max active udp ports; dropping");
                        return Admit::Dropped;
                    }
                    if !b.can_charge_held(src_key, packet.len()) {
                        return Admit::Dropped;
                    }
                    b.active += 1;
                    if proto == Proto::Udp {
                        b.active_udp += 1;
                    }
                    b.acquire_src(proto, port, src_key);
                    b.charge_held(src_key, packet.len());
                }
                let now = inner.now();
                let Some(generation) = inner.request_open(proto, port, now, src_key) else {
                    let mut b = inner.budget.lock();
                    b.release_held_packet(src_key, packet.len());
                    b.release_port(proto, port, Some(src_key));
                    return Admit::Dropped;
                };
                tracing::trace!(?proto, %port, generation, "port gate: opening");
                inner
                    .held
                    .entry((proto, port))
                    .or_default()
                    .push((src_key, packet.to_vec()));
                inner.local_held_bytes += packet.len();
                Admit::Held
            }
        }
    }

    /// Listener `port_ref` is registered: release its held packets, then open the port. Ignored
    /// unless that exact generation is still opening.
    ///
    /// Releasing under the lock keeps ordering: anything arriving meanwhile waits and is passed
    /// after the held packets. Returns how many held packets the ingress queue refused.
    pub(crate) fn mark_open(&self, (proto, port, generation): PortRef) -> usize {
        let mut inner = self.lock();
        let Some(slot) = inner.table(proto).get(port).copied() else {
            return 0;
        };
        if slot.state != State::Opening || slot.generation != generation {
            return 0;
        }
        let held = inner.take_held(proto, port);
        let refused = held
            .iter()
            .filter(|(_, p)| {
                !(if inner.batch_ingress {
                    inner.ingress.try_send_deferred(p)
                } else {
                    inner.ingress.try_send(p)
                })
            })
            .count();
        let now = inner.now();
        if let Some(slot) = inner.table_mut(proto).get_mut(port) {
            slot.state = State::Open;
            slot.last = now;
        }
        if inner.batch_ingress && !held.is_empty() {
            inner.ingress.notify_receive();
        }
        tracing::debug!(?proto, %port, generation, released = held.len(), refused, "port gate: open");
        refused
    }

    /// Return `true` iff `port_ref` is still the current `State::Opening` generation for its slot.
    pub(crate) fn is_opening(&self, (proto, port, generation): PortRef) -> bool {
        let inner = self.lock();
        inner
            .table(proto)
            .get(port)
            .is_some_and(|slot| slot.state == State::Opening && slot.generation == generation)
    }

    /// Listener `port_ref` has ended (exited, failed, panicked or was aborted). Ignored unless it
    /// is the port's current generation. If the port was closing and packets arrived meanwhile, it
    /// re-opens right away with a new generation, returned for the manager to start; otherwise the
    /// port closes and anything still held for it is dropped.
    pub(crate) fn listener_ended(&self, (proto, port, generation): PortRef) -> Option<PortRef> {
        let mut inner = self.lock();
        let slot = inner.table(proto).get(port).copied()?;
        if slot.state == State::Closed || slot.generation != generation {
            return None;
        }
        let has_held = inner
            .held
            .get(&(proto, port))
            .is_some_and(|h| !h.is_empty());
        if slot.state == State::Closing && has_held {
            let old_owner = inner
                .table_mut(proto)
                .get_mut(port)
                .and_then(|s| s.owner_src.take());
            let raw_held = inner.held.remove(&(proto, port)).unwrap_or_default();
            let old_bytes: usize = raw_held.iter().map(|(_, p)| p.len()).sum();
            inner.local_held_bytes = inner.local_held_bytes.saturating_sub(old_bytes);

            let reopen_owner = {
                let mut b = inner.budget.lock();
                for (src, pkt) in &raw_held {
                    b.release_held_packet(*src, pkt.len());
                }
                if let Some(src) = old_owner {
                    b.release_src(proto, port, src);
                }
                let mut kept = Vec::with_capacity(raw_held.len());
                let mut kept_bytes = 0usize;
                for (src, pkt) in raw_held {
                    if b.can_admit_src(proto, port, src) && b.can_charge_held(src, pkt.len()) {
                        b.charge_held(src, pkt.len());
                        kept_bytes += pkt.len();
                        kept.push((src, pkt));
                    }
                }
                if let Some(&(new_owner, _)) = kept.first() {
                    b.acquire_src(proto, port, new_owner);
                    Some((new_owner, kept, kept_bytes))
                } else {
                    b.release_port(proto, port, None);
                    None
                }
            };
            if let Some((new_owner, kept, kept_bytes)) = reopen_owner {
                let now = inner.now();
                let new_generation = inner.bump_generation();
                inner.local_held_bytes += kept_bytes;
                inner.held.insert((proto, port), kept);
                inner.table_mut(proto).insert(
                    port,
                    Slot {
                        state: State::Opening,
                        generation: new_generation,
                        last: now,
                        owner_src: Some(new_owner),
                    },
                );
                return Some((proto, port, new_generation));
            }
            inner.table_mut(proto).remove(port);
            return None;
        }
        inner.take_held(proto, port);
        let owner_src = inner
            .table_mut(proto)
            .remove(port)
            .and_then(|s| s.owner_src);
        inner.budget.release_port(proto, port, owner_src);
        None
    }

    /// Claim the listeners to tear down, moving each to `Closing` atomically with the check: open
    /// ports idle for at least `idle` (and not `busy`), and ports stuck opening for at least
    /// `open_timeout`, whose held packets are dropped. The manager aborts each returned
    /// generation and reports it back through [`listener_ended`](Self::listener_ended).
    #[cfg(test)]
    pub(crate) fn claim_for_teardown(
        &self,
        idle: Duration,
        open_timeout: Duration,
        busy: impl Fn(Proto, u16) -> bool,
    ) -> Vec<PortRef> {
        self.claim_for_teardown_by_activity(idle, idle, open_timeout, |proto, port| {
            (busy(proto, port), true)
        })
    }

    pub(crate) fn claim_for_teardown_by_activity(
        &self,
        idle: Duration,
        udp_unvalidated_idle: Duration,
        open_timeout: Duration,
        status: impl Fn(Proto, u16) -> (bool, bool),
    ) -> Vec<PortRef> {
        let mut inner = self.lock();
        let now = inner.now();
        let secs = |d: Duration| u32::try_from(d.as_secs()).unwrap_or(u32::MAX);
        let (idle, udp_unvalidated_idle, open_timeout) =
            (secs(idle), secs(udp_unvalidated_idle), secs(open_timeout));
        let mut claimed = Vec::new();
        let mut stale_opening = Vec::new();
        for proto in [Proto::Tcp, Proto::Udp] {
            for (&port, slot) in inner.table_mut(proto).iter_mut() {
                let age = now.saturating_sub(slot.last);
                match slot.state {
                    State::Open => {
                        let (is_busy, has_activity) = status(proto, port);
                        if is_busy {
                            // Refresh idle timestamp whenever a flow or accepted/forwarded counter
                            // proved genuine activity since the last sweep (`[M-11]`).
                            slot.last = now;
                            continue;
                        }
                        let limit = if !has_activity {
                            udp_unvalidated_idle
                        } else {
                            idle
                        };
                        if age < limit {
                            continue;
                        }
                    }
                    State::Opening if age >= open_timeout => stale_opening.push((proto, port)),
                    _ => continue,
                }
                slot.state = State::Closing;
                claimed.push((proto, port, slot.generation));
            }
        }
        for (proto, port) in stale_opening {
            tracing::warn!(?proto, %port, "port gate: listener never came up; dropping held packets");
            inner.take_held(proto, port);
        }
        claimed
    }
}

impl Inner {
    fn now(&self) -> u32 {
        u32::try_from(self.epoch.elapsed().as_secs()).unwrap_or(u32::MAX)
    }

    fn table(&self, proto: Proto) -> &PortTable {
        match proto {
            Proto::Tcp => &self.tcp,
            Proto::Udp => &self.udp,
        }
    }

    fn table_mut(&mut self, proto: Proto) -> &mut PortTable {
        match proto {
            Proto::Tcp => &mut self.tcp,
            Proto::Udp => &mut self.udp,
        }
    }

    fn bump_generation(&mut self) -> u32 {
        let g = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1).max(1);
        g
    }

    /// Move a closed port to `Opening` under a new generation and ask the manager to open it.
    fn request_open(
        &mut self,
        proto: Proto,
        port: u16,
        now: u32,
        src_ip: core::net::Ipv4Addr,
    ) -> Option<u32> {
        let generation = self.bump_generation();
        // Manager gone: nothing will ever open the port.
        self.open_requests.send((proto, port, generation)).ok()?;
        self.table_mut(proto).insert(
            port,
            Slot {
                state: State::Opening,
                generation,
                last: now,
                owner_src: Some(src_ip),
            },
        );
        Some(generation)
    }

    fn take_held(&mut self, proto: Proto, port: u16) -> Vec<(core::net::Ipv4Addr, Vec<u8>)> {
        let held = self.held.remove(&(proto, port)).unwrap_or_default();
        if !held.is_empty() {
            let mut freed = 0usize;
            let mut b = self.budget.lock();
            for (src, pkt) in &held {
                freed += pkt.len();
                b.release_held_packet(*src, pkt.len());
            }
            self.local_held_bytes = self.local_held_bytes.saturating_sub(freed);
        }
        held
    }

    fn pass(&self, packet: &[u8], admit: Option<AdmissionCallback<'_>>) -> Admit {
        let sent = match admit {
            Some(admit) => admit(packet),
            None => self.ingress.try_send(packet),
        };
        if sent { Admit::Passed } else { Admit::Dropped }
    }

    fn hold(
        &mut self,
        proto: Proto,
        port: u16,
        src_ip: core::net::Ipv4Addr,
        packet: &[u8],
    ) -> Admit {
        let held = self.held.entry((proto, port)).or_default();
        const MAX_HELD_BYTES_PER_PORT: usize = 16 * 1024;
        let port_bytes: usize = held.iter().map(|(_, p)| p.len()).sum();
        if held.len() >= MAX_HELD_PER_PORT
            || port_bytes.saturating_add(packet.len()) > MAX_HELD_BYTES_PER_PORT
        {
            return Admit::Dropped;
        }
        {
            let mut b = self.budget.lock();
            if !b.can_charge_held(src_ip, packet.len()) {
                return Admit::Dropped;
            }
            b.charge_held(src_ip, packet.len());
        }
        held.push((src_ip, packet.to_vec()));
        self.local_held_bytes += packet.len();
        Admit::Held
    }
}

/// `(protocol, destination port, opens a flow, src_v4, dst_v4)` for an unfragmented IPv4 TCP/UDP packet;
/// `None` for anything the gate passes through untouched.
fn classify(packet: &[u8]) -> Option<(Proto, u16, bool, core::net::Ipv4Addr, core::net::Ipv4Addr)> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.more_frags() || ip.frag_offset() != 0 {
        return None;
    }
    let src_ip = ip.src_addr();
    let dst_ip = ip.dst_addr();
    match ip.next_header() {
        IpProtocol::Tcp => {
            let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
            if tcp.dst_port() == 0 {
                return None;
            }
            Some((
                Proto::Tcp,
                tcp.dst_port(),
                tcp.syn() && !tcp.ack(),
                src_ip,
                dst_ip,
            ))
        }
        IpProtocol::Udp => {
            let udp = UdpPacket::new_checked(ip.payload()).ok()?;
            if udp.dst_port() == 0 {
                return None;
            }
            Some((Proto::Udp, udp.dst_port(), true, src_ip, dst_ip))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use ts_netstack_smoltcp::{WakingPipe, netcore::smoltcp::wire::Ipv4Address};

    use super::*;

    fn ipv4(proto: IpProtocol, payload: &[u8], frag_offset: u16) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut buf = vec![0u8; total];
        let mut ip = Ipv4Packet::new_unchecked(&mut buf);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(total as u16);
        ip.set_hop_limit(64);
        ip.set_next_header(proto);
        ip.set_frag_offset(frag_offset);
        ip.set_src_addr(Ipv4Address::new(100, 64, 0, 1));
        ip.set_dst_addr(Ipv4Address::new(1, 1, 1, 1));
        ip.payload_mut().copy_from_slice(payload);
        buf
    }

    fn tcp(dst_port: u16, syn: bool, ack: bool) -> Vec<u8> {
        let mut seg = vec![0u8; 20];
        let mut tcp = TcpPacket::new_unchecked(&mut seg);
        tcp.set_src_port(40000);
        tcp.set_dst_port(dst_port);
        tcp.set_header_len(20);
        tcp.set_syn(syn);
        tcp.set_ack(ack);
        ipv4(IpProtocol::Tcp, &seg, 0)
    }

    fn udp(dst_port: u16) -> Vec<u8> {
        let mut dg = vec![0u8; 8];
        let mut udp = UdpPacket::new_unchecked(&mut dg);
        udp.set_src_port(40000);
        udp.set_dst_port(dst_port);
        udp.set_len(8);
        ipv4(IpProtocol::Udp, &dg, 0)
    }

    fn gate(max_active: usize) -> (PortGate, OpenRequests, WakingPipe) {
        let (ours, netstack_side) = WakingPipe::unbounded();
        let (g, reqs) = PortGate::new(ours.tx, max_active);
        (g, reqs, netstack_side)
    }

    fn drain(rx: &mut WakingPipe) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| rx.rx.try_recv().map(|b| b.to_vec())).collect()
    }

    fn never_busy(_: Proto, _: u16) -> bool {
        false
    }

    #[test]
    fn cold_syn_is_held_then_released_in_order() {
        let (g, mut reqs, mut ns) = gate(16);
        let syn1 = tcp(443, true, false);
        let syn2 = tcp(443, true, false);

        assert_eq!(g.ingress(&syn1), Admit::Held);
        assert_eq!(g.ingress(&syn2), Admit::Held);
        // Exactly one open request for the port, however many SYNs raced it.
        let r = reqs.0.try_recv().unwrap();
        assert_eq!((r.0, r.1), (Proto::Tcp, 443));
        assert!(reqs.0.try_recv().is_err());
        assert!(drain(&mut ns).is_empty());

        assert_eq!(g.mark_open(r), 0);
        assert_eq!(drain(&mut ns), vec![syn1, syn2]);

        let data = tcp(443, false, true);
        assert_eq!(g.ingress(&data), Admit::Passed);
        assert_eq!(drain(&mut ns), vec![data]);
    }

    #[test]
    fn cold_udp_is_held_then_released() {
        let (g, mut reqs, mut ns) = gate(16);
        let q = udp(53);
        assert_eq!(g.ingress(&q), Admit::Held);
        let r = reqs.0.try_recv().unwrap();
        assert_eq!((r.0, r.1), (Proto::Udp, 53));
        g.mark_open(r);
        assert_eq!(drain(&mut ns), vec![q]);
    }

    #[test]
    fn non_syn_and_non_ipv4_pass_through_closed_ports() {
        let (g, mut reqs, mut ns) = gate(16);
        let ack = tcp(443, false, true);
        assert_eq!(g.ingress(&ack), Admit::Passed);
        let v6 = {
            let mut p = vec![0u8; 40];
            p[0] = 0x60;
            p
        };
        assert_eq!(g.ingress(&v6), Admit::Passed);
        // Orphaned trailing IPv4 fragment without a recorded first fragment is dropped (`[M-10]`).
        let mut frag = udp(53);
        Ipv4Packet::new_unchecked(&mut frag).set_frag_offset(8);
        assert_eq!(g.ingress(&frag), Admit::Dropped);
        assert!(reqs.0.try_recv().is_err());
        assert_eq!(drain(&mut ns).len(), 2);
    }

    #[test]
    fn listener_failure_drops_held_and_next_syn_reopens() {
        let (g, mut reqs, mut ns) = gate(16);
        assert_eq!(g.ingress(&tcp(8080, true, false)), Admit::Held);
        let r = reqs.0.try_recv().unwrap();
        assert_eq!(g.listener_ended(r), None);
        // A late Ready for the failed listener releases nothing.
        g.mark_open(r);
        assert!(drain(&mut ns).is_empty());
        assert_eq!(g.ingress(&tcp(8080, true, false)), Admit::Held);
        let r2 = reqs.0.try_recv().unwrap();
        assert_ne!(r2.2, r.2, "a re-open is a new generation");
    }

    /// Review finding: a delayed Ready from an old listener must not release packets held for a
    /// newer one that isn't registered yet.
    #[test]
    fn stale_ready_does_not_release_new_generation() {
        let (g, mut reqs, mut ns) = gate(16);
        g.ingress(&tcp(443, true, false));
        let old = reqs.0.try_recv().unwrap();
        g.listener_ended(old);
        let new_syn = tcp(443, true, false);
        assert_eq!(g.ingress(&new_syn), Admit::Held);
        let new = reqs.0.try_recv().unwrap();
        g.mark_open(old);
        assert!(
            drain(&mut ns).is_empty(),
            "released SYN before the new listener registered"
        );
        g.mark_open(new);
        assert_eq!(drain(&mut ns), vec![new_syn]);
    }

    /// Review finding: a delayed exit of an old listener must not close the port's newer listener
    /// or drop what it holds.
    #[test]
    fn stale_exit_does_not_close_new_generation() {
        let (g, mut reqs, mut ns) = gate(16);
        g.ingress(&tcp(443, true, false));
        let old = reqs.0.try_recv().unwrap();
        g.mark_open(old);
        drain(&mut ns);
        // Reaped idle, then torn down; a new SYN arrives after teardown.
        assert_eq!(
            g.claim_for_teardown(Duration::ZERO, Duration::MAX, never_busy),
            vec![old]
        );
        assert_eq!(g.listener_ended(old), None);
        let new_syn = tcp(443, true, false);
        g.ingress(&new_syn);
        let new = reqs.0.try_recv().unwrap();
        // A second, stale report for the old generation changes nothing.
        assert_eq!(g.listener_ended(old), None);
        g.mark_open(new);
        assert_eq!(drain(&mut ns), vec![new_syn]);
    }

    /// Review finding: a SYN that arrives while an idle port is being torn down is held and
    /// re-opens the port once teardown completes, instead of racing the old listener's removal.
    #[test]
    fn syn_during_teardown_is_held_and_reopens() {
        let (g, mut reqs, mut ns) = gate(16);
        g.ingress(&tcp(443, true, false));
        let old = reqs.0.try_recv().unwrap();
        g.mark_open(old);
        drain(&mut ns);
        assert_eq!(
            g.claim_for_teardown(Duration::ZERO, Duration::MAX, never_busy),
            vec![old]
        );
        let syn = tcp(443, true, false);
        assert_eq!(g.ingress(&syn), Admit::Held);
        // Non-initiating traffic for flows that outlive the listener still passes.
        assert_eq!(g.ingress(&tcp(443, false, true)), Admit::Passed);
        drain(&mut ns);
        let new = g.listener_ended(old).expect("held SYN re-opens the port");
        assert_eq!((new.0, new.1), (Proto::Tcp, 443));
        assert_ne!(new.2, old.2);
        g.mark_open(new);
        assert_eq!(drain(&mut ns), vec![syn]);
    }

    #[test]
    fn teardown_claims_only_idle_open_ports_not_busy_or_opening() {
        let (g, mut reqs, _ns) = gate(16);
        g.ingress(&tcp(443, true, false));
        g.ingress(&udp(443));
        g.ingress(&tcp(80, true, false));
        let a = reqs.0.try_recv().unwrap();
        let b = reqs.0.try_recv().unwrap();
        let _opening = reqs.0.try_recv().unwrap();
        g.mark_open(a);
        g.mark_open(b);
        // UDP 443 is busy (live flows); TCP 80 is still opening and within its open timeout.
        let claimed = g.claim_for_teardown(Duration::ZERO, Duration::MAX, |p, _| p == Proto::Udp);
        assert_eq!(claimed, vec![a]);
        // Claimed ports aren't claimed twice.
        assert!(
            g.claim_for_teardown(Duration::ZERO, Duration::MAX, |p, _| p == Proto::Udp)
                .is_empty()
        );
        // Nothing is idle for an hour.
        assert!(
            g.claim_for_teardown(Duration::from_secs(3600), Duration::MAX, never_busy)
                .is_empty()
        );
    }

    #[test]
    fn stuck_opening_is_claimed_and_its_held_packets_dropped() {
        let (g, mut reqs, mut ns) = gate(16);
        g.ingress(&tcp(9000, true, false));
        let r = reqs.0.try_recv().unwrap();
        assert_eq!(
            g.claim_for_teardown(Duration::MAX, Duration::ZERO, never_busy),
            vec![r]
        );
        assert_eq!(
            g.listener_ended(r),
            None,
            "dropped packets don't re-open the port"
        );
        g.mark_open(r);
        assert!(drain(&mut ns).is_empty());
    }

    #[test]
    fn caps_bound_active_ports_and_held_packets() {
        let (g, mut reqs, _ns) = gate(2);
        assert_eq!(g.ingress(&tcp(1, true, false)), Admit::Held);
        assert_eq!(g.ingress(&udp(2)), Admit::Held);
        assert_eq!(g.ingress(&tcp(3, true, false)), Admit::Dropped);
        let first = reqs.0.try_recv().unwrap();
        assert!(reqs.0.try_recv().is_ok());
        assert!(reqs.0.try_recv().is_err());

        for _ in 1..MAX_HELD_PER_PORT {
            assert_eq!(g.ingress(&tcp(1, true, false)), Admit::Held);
        }
        assert_eq!(g.ingress(&tcp(1, true, false)), Admit::Dropped);

        // Ending a listener frees its active slot.
        g.listener_ended(first);
        assert_eq!(g.ingress(&tcp(3, true, false)), Admit::Held);
    }

    #[test]
    fn port_zero_is_passed_without_opening_and_is_opening_rejects_claimed_request() {
        let (g, mut reqs, mut ns) = gate(4);
        assert_eq!(g.ingress(&tcp(0, true, false)), Admit::Passed);
        assert_eq!(g.ingress(&udp(0)), Admit::Passed);
        assert!(reqs.0.try_recv().is_err());
        assert_eq!(drain(&mut ns).len(), 2);

        // [M-21] If `claim_for_teardown` claims an `Opening` slot BEFORE `requests` dequeues it,
        // `is_opening` returns `false` and `listener_ended` recovers the slot to `Closed`.
        assert_eq!(g.ingress(&tcp(9100, true, false)), Admit::Held);
        let claimed = g.claim_for_teardown(Duration::MAX, Duration::ZERO, never_busy);
        assert_eq!(claimed.len(), 1);
        let stale_req = reqs.0.try_recv().unwrap();
        assert_eq!(claimed[0], stale_req);
        assert!(!g.is_opening(stale_req));
        assert_eq!(g.listener_ended(stale_req), None);
        // Port 9100 can now cleanly open again under a fresh generation.
        assert_eq!(g.ingress(&tcp(9100, true, false)), Admit::Held);
        let fresh_req = reqs.0.try_recv().unwrap();
        assert_ne!(fresh_req.2, stale_req.2);
        assert!(g.is_opening(fresh_req));
    }

    #[test]
    fn m09_port_gate_prefilters_forbidden_dst_and_enforces_per_src_cap() {
        let (g, mut reqs, _ns) = gate(512);
        let mut imds = tcp(80, true, false);
        Ipv4Packet::new_unchecked(&mut imds)
            .set_dst_addr(core::net::Ipv4Addr::new(169, 254, 169, 254));
        assert_eq!(g.ingress(&imds), Admit::Dropped);
        assert!(reqs.0.try_recv().is_err());

        for p in 1u16..=256 {
            assert_eq!(g.ingress(&tcp(p, true, false)), Admit::Held);
        }
        assert_eq!(g.ingress(&tcp(257, true, false)), Admit::Dropped);

        let mut other_src = tcp(257, true, false);
        Ipv4Packet::new_unchecked(&mut other_src)
            .set_src_addr(core::net::Ipv4Addr::new(100, 64, 0, 99));
        assert_eq!(g.ingress(&other_src), Admit::Held);
    }

    #[test]
    fn h08_exit_dns_carveout_udp_refusal_and_closing_src_cap() {
        let (g, _reqs, _ns) = gate(512);
        let (_tx, rx) = tokio::sync::watch::channel(crate::class::RouteTable::new(["0.0.0.0/0"
            .parse::<ipnet::IpNet>()
            .unwrap()]));
        g.set_routes(rx);
        g.set_refuses_exit_dsts(false);
        g.set_redirects_exit_dns(true);
        g.set_refuses_exit_udp(false);

        let mut priv_dns = udp(53);
        Ipv4Packet::new_unchecked(&mut priv_dns)
            .set_dst_addr(core::net::Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(g.ingress(&priv_dns), Admit::Held);

        let mut priv_http = tcp(80, true, false);
        Ipv4Packet::new_unchecked(&mut priv_http)
            .set_dst_addr(core::net::Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(g.ingress(&priv_http), Admit::Dropped);

        g.set_refuses_exit_udp(true);
        assert_eq!(g.ingress(&udp(5353)), Admit::Dropped);

        // `Closing -> Opening` must enforce per-source cap (256).
        let (g2, _reqs2, _ns2) = gate(512);
        assert_eq!(g2.ingress(&tcp(4000, true, false)), Admit::Held);
        let claimed = g2.claim_for_teardown(Duration::MAX, Duration::ZERO, never_busy);
        assert_eq!(claimed.len(), 1);
        for p in 4001u16..=4255 {
            assert_eq!(g2.ingress(&tcp(p, true, false)), Admit::Held);
        }
        assert_eq!(g2.ingress(&tcp(4000, true, false)), Admit::Dropped);
    }

    #[test]
    fn m11_routes_configured_drops_unadvertised_frags_port0_and_non_tcp_udp_while_passing_valid_trailing_frag()
     {
        let (g, mut reqs, _ns) = gate(16);
        let (_tx, rx) = tokio::sync::watch::channel(crate::class::RouteTable::new([
            "10.0.0.0/24".parse::<ipnet::IpNet>().unwrap(),
            "169.254.0.0/16".parse::<ipnet::IpNet>().unwrap(),
        ]));
        g.set_routes(rx);

        let mut unadv_frag = udp(53);
        Ipv4Packet::new_unchecked(&mut unadv_frag)
            .set_dst_addr(core::net::Ipv4Addr::new(203, 0, 113, 1));
        Ipv4Packet::new_unchecked(&mut unadv_frag).set_frag_offset(8);
        assert_eq!(g.ingress(&unadv_frag), Admit::Dropped);

        let mut port0 = udp(0);
        Ipv4Packet::new_unchecked(&mut port0).set_dst_addr(core::net::Ipv4Addr::new(10, 0, 0, 5));
        assert_eq!(g.ingress(&port0), Admit::Dropped);

        let icmp = ipv4(IpProtocol::Icmp, &[8, 0, 0, 0, 0, 0, 0, 0], 0);
        let mut icmp_adv = icmp;
        Ipv4Packet::new_unchecked(&mut icmp_adv)
            .set_dst_addr(core::net::Ipv4Addr::new(10, 0, 0, 5));
        assert_eq!(g.ingress(&icmp_adv), Admit::Dropped);

        // Orphaned trailing fragment with no preceding first fragment must be dropped (`[M-10]`).
        let mut orphan_frag = udp(53);
        Ipv4Packet::new_unchecked(&mut orphan_frag)
            .set_dst_addr(core::net::Ipv4Addr::new(10, 0, 0, 5));
        Ipv4Packet::new_unchecked(&mut orphan_frag).set_ident(0x1111);
        Ipv4Packet::new_unchecked(&mut orphan_frag).set_frag_offset(8);
        assert_eq!(g.ingress(&orphan_frag), Admit::Dropped);

        // Open UDP port 53 first (fragments to closed ports are dropped pre-stack), then verify
        // first fragment + matching trailing fragment to an advertised open port pass.
        let mut open_q = udp(53);
        Ipv4Packet::new_unchecked(&mut open_q).set_dst_addr(core::net::Ipv4Addr::new(10, 0, 0, 5));
        assert_eq!(g.ingress(&open_q), Admit::Held);
        let req = reqs.0.try_recv().unwrap();
        assert_eq!((req.0, req.1), (Proto::Udp, 53));
        g.mark_open(req);

        let mut first_frag = udp(53);
        {
            let mut ip = Ipv4Packet::new_unchecked(&mut first_frag);
            ip.set_dst_addr(core::net::Ipv4Addr::new(10, 0, 0, 5));
            ip.set_ident(0x4242);
            ip.set_more_frags(true);
            ip.set_frag_offset(0);
        }
        assert_eq!(g.ingress(&first_frag), Admit::Passed);

        let mut valid_frag = udp(53);
        {
            let mut ip = Ipv4Packet::new_unchecked(&mut valid_frag);
            ip.set_dst_addr(core::net::Ipv4Addr::new(10, 0, 0, 5));
            ip.set_ident(0x4242);
            ip.set_frag_offset(8);
        }
        assert_eq!(g.ingress(&valid_frag), Admit::Passed);

        // First + trailing fragments to AWS IMDS (`169.254.169.254:53`) are both dropped.
        let mut meta_first = udp(53);
        {
            let mut ip = Ipv4Packet::new_unchecked(&mut meta_first);
            ip.set_dst_addr(core::net::Ipv4Addr::new(169, 254, 169, 254));
            ip.set_ident(0x9999);
            ip.set_more_frags(true);
            ip.set_frag_offset(0);
        }
        assert_eq!(g.ingress(&meta_first), Admit::Dropped);
        let mut meta_tail = udp(53);
        {
            let mut ip = Ipv4Packet::new_unchecked(&mut meta_tail);
            ip.set_dst_addr(core::net::Ipv4Addr::new(169, 254, 169, 254));
            ip.set_ident(0x9999);
            ip.set_frag_offset(8);
        }
        assert_eq!(g.ingress(&meta_tail), Admit::Dropped);

        // AWS VPC DNS (`169.254.169.253:53`) carve-out passes first + trailing fragments on open UDP 53.
        let mut vpc_first = udp(53);
        {
            let mut ip = Ipv4Packet::new_unchecked(&mut vpc_first);
            ip.set_dst_addr(core::net::Ipv4Addr::new(169, 254, 169, 253));
            ip.set_ident(0x9998);
            ip.set_more_frags(true);
            ip.set_frag_offset(0);
        }
        assert_eq!(g.ingress(&vpc_first), Admit::Passed);
        let mut vpc_tail = udp(53);
        {
            let mut ip = Ipv4Packet::new_unchecked(&mut vpc_tail);
            ip.set_dst_addr(core::net::Ipv4Addr::new(169, 254, 169, 253));
            ip.set_ident(0x9998);
            ip.set_frag_offset(8);
        }
        assert_eq!(g.ingress(&vpc_tail), Admit::Passed);
    }

    #[test]
    fn post_b654850_src_quota_key_and_per_src_flow_limiter() {
        assert_eq!(
            src_quota_key(core::net::Ipv4Addr::new(100, 64, 1, 7)),
            core::net::Ipv4Addr::new(100, 64, 1, 7)
        );
        assert_eq!(
            src_quota_key(core::net::Ipv4Addr::new(127, 0, 0, 2)),
            core::net::Ipv4Addr::new(127, 0, 0, 2)
        );
        assert_eq!(
            src_quota_key(core::net::Ipv4Addr::new(198, 51, 100, 42)),
            core::net::Ipv4Addr::new(198, 51, 100, 0)
        );
        let lim = Arc::new(PerSrcFlowLimiter::new(2));
        let g1 = lim
            .try_acquire(core::net::IpAddr::V4(core::net::Ipv4Addr::new(
                198, 51, 100, 1,
            )))
            .unwrap();
        let g2 = lim
            .try_acquire(core::net::IpAddr::V4(core::net::Ipv4Addr::new(
                198, 51, 100, 2,
            )))
            .unwrap();
        assert!(
            lim.try_acquire(core::net::IpAddr::V4(core::net::Ipv4Addr::new(
                198, 51, 100, 3
            )))
            .is_none(),
            "same /24 must share quota"
        );
        drop(g1);
        assert!(
            lim.try_acquire(core::net::IpAddr::V4(core::net::Ipv4Addr::new(
                198, 51, 100, 3
            )))
            .is_some()
        );
        drop(g2);
    }

    #[test]
    fn post_33064f1_port_gate_udp_caps_and_unvalidated_udp_reap() {
        let (gate_a, _reqs, _ns) = gate(1024);
        // Single source hits `MAX_UDP_PORTS_PER_SRC` (64) while TCP remains open.
        for port in 1..=crate::all_port::MAX_UDP_PORTS_PER_SRC {
            assert_eq!(gate_a.ingress(&udp(port as u16)), Admit::Held);
        }
        assert_eq!(
            gate_a.ingress(&udp((crate::all_port::MAX_UDP_PORTS_PER_SRC + 1) as u16)),
            Admit::Dropped
        );
        assert_eq!(gate_a.ingress(&tcp(80, true, false)), Admit::Held);

        // Global UDP cap (`MAX_UDP_PORTS` = 256) rejects port 257 across distinct sources.
        let mut g2_count = crate::all_port::MAX_UDP_PORTS_PER_SRC;
        let mut src_idx = 2u8;
        while g2_count < crate::all_port::MAX_UDP_PORTS {
            let mut pkt = udp((g2_count + 1) as u16);
            {
                let mut ip = Ipv4Packet::new_unchecked(&mut pkt);
                ip.set_src_addr(core::net::Ipv4Addr::new(100, 64, 1, src_idx));
            }
            if g2_count.is_multiple_of(crate::all_port::MAX_UDP_PORTS_PER_SRC) {
                src_idx = src_idx.wrapping_add(1);
            }
            assert_eq!(gate_a.ingress(&pkt), Admit::Held);
            g2_count += 1;
        }
        let mut overflow = udp(5000);
        {
            let mut ip = Ipv4Packet::new_unchecked(&mut overflow);
            ip.set_src_addr(core::net::Ipv4Addr::new(100, 64, 9, 9));
        }
        assert_eq!(gate_a.ingress(&overflow), Admit::Dropped);

        // Unvalidated UDP and TCP ports reap at `udp_unvalidated_idle` while validated TCP waits for `idle`.
        let (g3, mut reqs3, _ns3) = gate(64);
        assert_eq!(g3.ingress(&udp(5353)), Admit::Held);
        assert_eq!(g3.ingress(&tcp(443, true, false)), Admit::Held);
        assert_eq!(g3.ingress(&tcp(8443, true, false)), Admit::Held);
        let r1 = reqs3.0.try_recv().unwrap();
        let r2 = reqs3.0.try_recv().unwrap();
        let r3 = reqs3.0.try_recv().unwrap();
        g3.mark_open(r1);
        g3.mark_open(r2);
        g3.mark_open(r3);
        {
            let mut inner = g3.lock();
            inner.table_mut(Proto::Udp).get_mut(5353).unwrap().last = 0;
            inner.table_mut(Proto::Tcp).get_mut(443).unwrap().last = 0;
            inner.table_mut(Proto::Tcp).get_mut(8443).unwrap().last = 0;
            // Fake elapsed >= 20s by shifting epoch backwards isn't possible; simulate via age 0 vs idle 0/120.
        }
        let claimed = g3.claim_for_teardown_by_activity(
            Duration::from_secs(120),
            Duration::from_secs(0),
            Duration::from_secs(10),
            |proto, port| (false, proto == Proto::Tcp && port == 8443),
        );
        assert_eq!(claimed, vec![r2, r1]);
    }

    #[test]
    fn shared_port_budget_prevents_multi_shard_amplification_and_reclaims_on_drop() {
        // Global max_active = 6 across 4 sharded PortGates (NOT 4 * 6 = 24), and max_held_bytes = 260.
        let budget = SharedPortBudget::new_with_max_held(6, 260);
        let mut shards: Vec<(PortGate, OpenRequests, WakingPipe)> = (0..4)
            .map(|_| {
                let (ours, ns) = WakingPipe::unbounded();
                let (g, reqs) = PortGate::new_with_budget(ours.tx, budget.clone());
                (g, reqs, ns)
            })
            .collect();

        // Admit 6 40-byte TCP SYNs across the 4 shards (240 B <= 260 B, 6 <= 6 active).
        for i in 0..6usize {
            let pkt = tcp(1000 + i as u16, true, false);
            assert_eq!(pkt.len(), 40);
            assert_eq!(shards[i % 4].0.ingress(&pkt), Admit::Held);
        }

        // A 7th cold port on ANY shard must be rejected by the shared global active cap (6).
        assert_eq!(shards[3].0.ingress(&tcp(2000, true, false)), Admit::Dropped);

        // Even an additional 40B SYN to an ALREADY-opening port must be rejected by shared held_bytes (240 + 40 > 260).
        assert_eq!(shards[0].0.ingress(&tcp(1000, true, false)), Admit::Dropped);

        // Dropping shard 0 (which owns ports 1000 and 1004: 2 active ports + 80 held bytes)
        // must immediately reclaim its 2 active slots and 80 bytes in `budget`.
        let dropped_shard = shards.remove(0);
        drop(dropped_shard.0);

        // Now 2 new cold ports fit again across the surviving shards!
        assert_eq!(shards[0].0.ingress(&tcp(3000, true, false)), Admit::Held);
        assert_eq!(shards[1].0.ingress(&tcp(3001, true, false)), Admit::Held);
        assert_eq!(shards[2].0.ingress(&tcp(3002, true, false)), Admit::Dropped);
    }

    #[test]
    fn multi_shard_same_port_charges_one_distinct_per_src_port_and_caps_per_src_held_bytes() {
        // Large global active cap (1024) so MAX_UDP_PORTS_PER_SRC (64) is the binding per-src limit.
        let budget = SharedPortBudget::new(1024);
        let mut shards: Vec<(PortGate, OpenRequests, WakingPipe)> = (0..4)
            .map(|_| {
                let (ours, ns) = WakingPipe::unbounded();
                let (g, reqs) = PortGate::new_with_budget(ours.tx, budget.clone());
                (g, reqs, ns)
            })
            .collect();

        // One client (`100.64.0.1`) opens 64 distinct UDP ports (`1..=64`), fanning 16 hot ports
        // (`1..=16`) across ALL 4 shards (`64` materialized slots) + 48 more distinct ports (`17..=64`)
        // on 1 shard (`112` materialized slots <= `MAX_MATERIALIZED_UDP_PORTS_PER_SRC = 128`).
        for port in 1..=16u16 {
            for (g, reqs, _ns) in &mut shards {
                assert_eq!(
                    g.ingress(&udp(port)),
                    Admit::Held,
                    "same port {port} across 4 shards must count as 1 distinct UDP port for client"
                );
                let r = reqs.0.try_recv().unwrap();
                g.mark_open(r);
            }
        }
        for port in 17..=64u16 {
            let (g, reqs, _ns) = &mut shards[(port as usize) % 4];
            assert_eq!(g.ingress(&udp(port)), Admit::Held);
            let r = reqs.0.try_recv().unwrap();
            g.mark_open(r);
        }
        assert_eq!(budget.lock().active_udp, 112);
        assert_eq!(
            budget.lock().active_udp_by_src.get(&core::net::Ipv4Addr::new(100, 64, 0, 1)),
            Some(&64),
            "client retains full 64 distinct UDP ports despite 16 ports fanned across 4 shards"
        );
        // 65th distinct UDP port for `100.64.0.1` is rejected by distinct-port cap (64).
        assert_eq!(shards[0].0.ingress(&udp(65)), Admit::Dropped);

        // Fanning more already-owned ports across remaining shards stops strictly at `128`
        // materialized UDP slots (`50%` of `MAX_UDP_PORTS = 256`, `[R2-I1]`), leaving >= 128 slots
        // guaranteed available for other tailnet peers (`100.64.0.2`)!
        for port in 17..=40u16 {
            for (s_idx, (g, reqs, _ns)) in shards.iter_mut().enumerate() {
                if s_idx == (port as usize) % 4 {
                    continue;
                }
                if g.ingress(&udp(port)) == Admit::Held {
                    let r = reqs.0.try_recv().unwrap();
                    g.mark_open(r);
                }
            }
        }
        assert_eq!(
            budget.lock().active_udp,
            128,
            "single peer must never materialize more than 128 / 256 global UDP listener slots"
        );
        assert_eq!(shards[0].0.ingress(&udp(45)), Admit::Dropped);

        let mut peer_b_udp = udp(9999);
        Ipv4Packet::new_unchecked(&mut peer_b_udp)
            .set_src_addr(core::net::Ipv4Addr::new(100, 64, 0, 2));
        assert_eq!(
            shards[0].0.ingress(&peer_b_udp),
            Admit::Held,
            "second peer must never be starved out of the remaining 50% global UDP port budget"
        );

        // Per-source held-byte sub-cap (`256 KiB` out of `1 MiB` global): one peer holding 256 KiB
        // across cold ports cannot starve a second peer (`100.64.0.2`).
        let held_budget = SharedPortBudget::new(1024);
        let (ours, _ns) = WakingPipe::unbounded();
        let (g_hold, reqs_hold) = PortGate::new_with_budget(ours.tx, held_budget.clone());
        let big_payload = vec![0u8; 8000]; // 8020 B total IPv4 UDP packet
        let mk_udp = |src_last: u8, dport: u16| {
            let mut dg = vec![0u8; 8 + big_payload.len()];
            let mut u = UdpPacket::new_unchecked(&mut dg);
            u.set_src_port(40000);
            u.set_dst_port(dport);
            u.set_len((8 + big_payload.len()) as u16);
            u.payload_mut().copy_from_slice(&big_payload);
            let mut p = ipv4(IpProtocol::Udp, &dg, 0);
            Ipv4Packet::new_unchecked(&mut p)
                .set_src_addr(core::net::Ipv4Addr::new(100, 64, 0, src_last));
            p
        };
        let mut admitted_a = 0usize;
        for p in 0..40u16 {
            if g_hold.ingress(&mk_udp(1, 10_000 + p)) == Admit::Held {
                admitted_a += 1;
            }
        }
        assert!(
            (30..40).contains(&admitted_a),
            "peer A capped at 256 KiB held ({admitted_a})"
        );
        assert_eq!(
            g_hold.ingress(&mk_udp(2, 20_000)),
            Admit::Held,
            "peer B must still be admitted under the remaining 768 KiB global hold budget"
        );

        // Also verify `request_open` send-failure rollback when `OpenRequests` receiver is dropped.
        drop(reqs_hold);
        let before_active = held_budget.lock().active;
        let before_held = held_budget.lock().held_bytes;
        assert_eq!(g_hold.ingress(&mk_udp(2, 20_001)), Admit::Dropped);
        assert_eq!(held_budget.lock().active, before_active);
        assert_eq!(held_budget.lock().held_bytes, before_held);
    }

    #[test]
    fn port_gate_bitset_and_map_stay_in_sync_across_open_expire_reopen_and_cap() {
        let check_sync = |g: &PortGate| {
            let inner = g.lock();
            inner.tcp.assert_invariants();
            inner.udp.assert_invariants();
        };

        let (g, mut reqs, mut ns) = gate(4);
        check_sync(&g);

        // Rapid open -> mark_open -> claim_for_teardown -> SYN-during-closing reopen ->
        // mark_open -> expire -> close churn on the same ports (including boundary ports 1, 63, 64, 65535).
        let churn_ports: [u16; 4] = [1, 63, 64, u16::MAX];
        for round in 0..5u32 {
            let mut refs = Vec::new();
            for &p in &churn_ports {
                let pkt = if round % 2 == 0 {
                    tcp(p, true, false)
                } else {
                    udp(p)
                };
                assert_eq!(g.ingress(&pkt), Admit::Held);
                refs.push(reqs.0.try_recv().unwrap());
            }
            check_sync(&g);

            // At max_active = 4, a 5th port must be dropped without mutating bitset or map.
            assert_eq!(g.ingress(&tcp(5000, true, false)), Admit::Dropped);
            assert_eq!(g.ingress(&udp(5001)), Admit::Dropped);
            check_sync(&g);

            for r in &refs {
                g.mark_open(*r);
            }
            drain(&mut ns);
            check_sync(&g);

            // Claim all 4 idle ports for teardown -> Closing.
            let claimed = g.claim_for_teardown(Duration::ZERO, Duration::MAX, never_busy);
            assert_eq!(claimed.len(), 4);
            check_sync(&g);

            // While all 4 ports are Closing (at per-src cap = max_active = 4), an initiating packet
            // from the saturated source is dropped cleanly without desynchronizing bitset and map.
            let reopen_pkt = if round % 2 == 0 {
                tcp(churn_ports[0], true, false)
            } else {
                udp(churn_ports[0])
            };
            assert_eq!(g.ingress(&reopen_pkt), Admit::Dropped);
            check_sync(&g);

            // End one of the other Closing ports to free a budget slot, then send an initiating
            // packet to `churn_ports[0]` while it is still Closing so `listener_ended` transitions
            // Closing -> Opening (reopen), while the remaining ports transition Closing -> Closed.
            let mut remaining_claimed = Vec::new();
            let mut freed_one = false;
            for r in claimed {
                if !freed_one && r.1 != churn_ports[0] {
                    assert_eq!(g.listener_ended(r), None);
                    freed_one = true;
                    check_sync(&g);
                } else {
                    remaining_claimed.push(r);
                }
            }
            assert_eq!(g.ingress(&reopen_pkt), Admit::Held);
            check_sync(&g);

            let mut reopened_ref = None;
            for r in remaining_claimed {
                let res = g.listener_ended(r);
                if r.1 == churn_ports[0] {
                    reopened_ref = Some(res.expect("held packet during Closing must reopen"));
                } else {
                    assert_eq!(res, None);
                }
                check_sync(&g);
            }

            // Now 3 slots are free and 1 slot (`churn_ports[0]`) is Opening.
            let reopened = reopened_ref.unwrap();
            assert!(g.is_opening(reopened));
            g.mark_open(reopened);
            drain(&mut ns);
            check_sync(&g);

            // Expire and close the reopened port cleanly.
            let last_claimed = g.claim_for_teardown(Duration::ZERO, Duration::MAX, never_busy);
            assert_eq!(last_claimed, vec![reopened]);
            assert_eq!(g.listener_ended(reopened), None);
            check_sync(&g);
        }

        // All ports closed: both tables must be completely empty with zero bits set.
        {
            let inner = g.lock();
            assert!(inner.tcp.slots.is_empty());
            assert!(inner.udp.slots.is_empty());
            inner.tcp.assert_invariants();
            inner.udp.assert_invariants();
        }
    }
}
