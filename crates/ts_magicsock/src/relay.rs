//! Peer-relay client state: the `CallMeMaybeVia` → bind-handshake → relayed ping/pong path.
//!
//! A peer that cannot be reached directly may still be reachable through a **UDP relay server**
//! (upstream `net/udprelay`, driven client-side by `wgengine/magicsock/relaymanager.go`). The peer
//! asks a relay to allocate an endpoint for the two of us, then tells us about it over DERP with a
//! [`CallMeMaybeVia`][ts_disco_protocol::CallMeMaybeVia]. Before either side may push data through
//! that endpoint it must complete a 3-way bind handshake with the relay server:
//!
//! ```text
//!   us ──BindUDPRelayEndpoint (0x04, Geneve control)──────────▶ relay server
//!   us ◀─BindUDPRelayEndpointChallenge (0x05, Geneve control)── relay server
//!   us ──BindUDPRelayEndpointAnswer (0x06, Geneve control)────▶ relay server
//!   us ──disco Ping (Geneve, sealed to the PEER)─────────────▶ relay ──▶ peer
//!   us ◀─disco Pong (Geneve, sealed by the PEER)────────────── relay ◀── peer
//! ```
//!
//! Only after that pong does the relay `addr:port` become a usable path. Everything on the relay
//! leg is wrapped in a Geneve header ([`ts_packet::geneve`]) carrying the endpoint's VNI: the
//! three handshake messages with the control bit set (that is how the relay server knows to
//! terminate them rather than forward them), the relayed ping/pong and the WireGuard data without
//! it.
//!
//! Two framings, two trust levels — deliberately kept out of [`PeerPaths`][crate::PeerPaths]:
//! a relay `addr:port` is the *relay server's* address, not the peer's, so it must never become a
//! naked disco-ping target or a naked WireGuard destination. Mixing it into the direct candidate
//! set would do exactly that.

use core::{net::SocketAddr, time::Duration};
use std::{collections::HashMap, time::Instant};

use ts_keys::DiscoPublicKey;

use crate::{
    disco::TxId,
    path::TRUST_DURATION,
    quality::{DEFAULT_DIRECT_COST_PERMILLE, ProbeQuality, RELAY_SWITCH_HYSTERESIS_MS},
};

/// Maximum concurrent `RelayPath` slots tracked per target peer across *distinct* relay servers
/// (`server_disco`), allowing parallel Top-2 2-hop end-to-end RTT/loss racing without tearing down
/// the incumbent transit leg during comparison.
pub const MAX_RELAY_SLOTS_PER_PEER: usize = 2;

/// Maximum number of relay `addr:port`s accepted from one `CallMeMaybeVia`.
///
/// Anti-amplification, the relay-path analogue of
/// [`MAX_INBOUND_CALLMEMAYBE_ENDPOINTS`][crate::disco::MAX_INBOUND_CALLMEMAYBE_ENDPOINTS]: every
/// accepted address gets a bind message emitted from the real host socket, so an authenticated
/// peer that stuffed a `CallMeMaybeVia` with thousands of addresses could otherwise turn this node
/// into a host-sourced scanner. A real relay server advertises a handful of addresses (one per
/// address family per interface). Upstream applies no cap here, so this is deliberately stricter
/// than Go; the addresses beyond the cap are dropped, which at worst costs a relay path we would
/// have had.
pub(crate) const MAX_RELAY_ADDR_PORTS: usize = 8;

/// Maximum relayed disco pings outstanding on one relay endpoint at a time.
///
/// Mirrors Go's `limitPings` in `relayManager.handshakeServerEndpoint`: an inbound relayed ping
/// makes us send one back, so without a cap two peers could ping-amplify each other through the
/// relay. Go's comment — "inbound pings trigger outbound pings, so we want to be a little
/// defensive" — is the whole reason.
const MAX_RELAY_PINGS_IN_FLIGHT: usize = 10;

/// A relayed ping with no pong after this long is presumed lost and its record pruned, so the
/// in-flight map cannot grow for an endpoint that never answers. Matches the direct path's
/// equivalent bound.
const RELAY_PING_TIMEOUT: Duration = Duration::from_secs(5);

/// Window during which two simultaneous unconfirmed relay allocations from *different* relay
/// servers break ties deterministically by `server_disco`, so two peers that each initiated an
/// allocation on a different server at the same instant always converge on the same server.
const CROSS_SERVER_HANDSHAKE_TIEBREAK_WINDOW: Duration = Duration::from_secs(3);

/// Upper bound clamped onto peer-advertised `bind_lifetime` in [`RelayServerEndpoint::from_wire`]
/// so a malicious or misconfigured peer cannot pin unconfirmed relay slots indefinitely.
pub const MAX_RELAY_BIND_LIFETIME: Duration = Duration::from_secs(60);

/// Upper bound clamped onto peer-advertised `steady_state_lifetime` in
/// [`RelayServerEndpoint::from_wire`] so peer-supplied wire values cannot pin lapsed slots past 10m.
pub const MAX_RELAY_STEADY_STATE_LIFETIME: Duration = Duration::from_secs(600);

/// Lower bound on the RTT-adaptive grace window given to a dormant warm VNI's wake-up ping before
/// classifying the slot as stalled and unlocking DERP `0x08` re-allocation.
pub(crate) const MIN_WARM_WAKE_GRACE: Duration = Duration::from_millis(400);

/// Minimum spacing (`2s`) between on-demand wake retries on an unconfirmed `AnswerSent` slot.
const ANSWERSENT_WAKE_RETRY_INTERVAL: Duration = Duration::from_secs(2);

/// Upper bound on the RTT-adaptive grace window given to a dormant warm VNI's wake-up ping.
pub(crate) const MAX_WARM_WAKE_GRACE: Duration = Duration::from_millis(1200);

/// Fallback warm-wake grace window used if a confirmed slot somehow lacks an RTT sample.
const DEFAULT_WARM_WAKE_GRACE: Duration = Duration::from_millis(600);

pub(crate) type RelaySlotKey = (DiscoPublicKey, u32);

/// Dormant warm-standby or `AnswerSent` unconfirmed relay slot selected for an immediate 1-RTT
/// Geneve wake-up probe.
#[derive(Debug)]
pub(crate) struct DormantWakeCandidate {
    pub(crate) server_disco: DiscoPublicKey,
    pub(crate) addr: SocketAddr,
    pub(crate) vni: u32,
    pub(crate) cached_answer: Option<Vec<u8>>,
}

/// A relay endpoint a peer told us about (upstream `disco.UDPRelayEndpoint`, itself a mirror of
/// `net/udprelay/endpoint.ServerEndpoint`), in owned host-order form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayServerEndpoint {
    /// The relay server's disco key. The three bind-handshake messages are sealed to *this* key;
    /// the ping/pong that ride the same Geneve framing are sealed to the peer's.
    pub server_disco: DiscoPublicKey,
    /// The two client disco keys the relay server will accept on this endpoint. For a
    /// `CallMeMaybeVia` we act on, these must be exactly {our disco key, the sender's}.
    pub client_disco: [DiscoPublicKey; 2],
    /// The relay server's Lamport clock for this allocation. A later allocation for the same peer
    /// supersedes an earlier one; an equal-or-older one is ignored.
    pub lamport_id: u64,
    /// The Geneve Virtual Network Identifier that selects this endpoint on the relay server.
    pub vni: u32,
    /// How long the server keeps the endpoint while the handshake is still in progress.
    pub bind_lifetime: Duration,
    /// How long the server keeps the endpoint once bound and idle.
    pub steady_state_lifetime: Duration,
    /// The relay server's candidate addresses, already capped at `MAX_RELAY_ADDR_PORTS`.
    pub addr_ports: Vec<SocketAddr>,
}

impl RelayServerEndpoint {
    /// Read a wire [`UdpRelayEndpoint`][ts_disco_protocol::UdpRelayEndpoint] into owned form,
    /// keeping at most [`MAX_RELAY_ADDR_PORTS`] addresses.
    pub(crate) fn from_wire(wire: &ts_disco_protocol::UdpRelayEndpoint) -> Self {
        Self {
            server_disco: wire.server_disco,
            client_disco: wire.client_disco,
            lamport_id: wire.lamport_id(),
            vni: wire.vni(),
            bind_lifetime: wire.bind_lifetime().min(MAX_RELAY_BIND_LIFETIME),
            steady_state_lifetime: wire
                .steady_state_lifetime()
                .min(MAX_RELAY_STEADY_STATE_LIFETIME),
            addr_ports: wire
                .addr_ports
                .iter()
                .map(|e| e.socket_addr())
                .filter(|a| a.port() != 0)
                .take(MAX_RELAY_ADDR_PORTS)
                .collect(),
        }
    }

    /// Whether this endpoint was allocated for exactly the pair (`us`, `peer`).
    ///
    /// Fail-closed identity check on an otherwise peer-supplied message: the relay server will
    /// only carry traffic for the two keys it was told about, so a `CallMeMaybeVia` naming any
    /// other pair is either a mistake or an attempt to make us handshake against an endpoint that
    /// is not ours. Order is not significant — the server does not assign the slots by role.
    pub(crate) fn is_for_pair(&self, us: &DiscoPublicKey, peer: &DiscoPublicKey) -> bool {
        let [a, b] = &self.client_disco;
        (a == us && b == peer) || (a == peer && b == us)
    }
}

/// How far through the 3-way bind handshake one relay endpoint has got.
///
/// Only the client-side states of Go's `disco.BindUDPRelayHandshakeState`; the server-side ones
/// (`ChallengeSent`, `AnswerReceived`) belong to a relay server, which this fork is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum HandshakeState {
    /// We sent [`BindUdpRelayEndpoint`][ts_disco_protocol::BindUdpRelayEndpoint] to every
    /// candidate address and are waiting for a challenge.
    BindSent,
    /// We answered a challenge and pinged the peer through the relay; waiting for the pong that
    /// makes the path usable.
    AnswerSent,
}

/// What one endpoint's bind handshake is currently bound to, which decides how an inbound relayed
/// ping or pong on that endpoint is matched against the address it came from.
///
/// Upstream `relayManager` keys outstanding handshake work by `addrPortVNI{from, vni}`, recorded
/// when it accepts the challenge that work answers (`wgengine/magicsock/relaymanager.go:611-635`),
/// and hands a relayed ping or pong to a handshake only under that key (`:653-663`); before the
/// challenge is answered the handshake ignores a relayed ping outright (`:983-986`), and the path
/// it makes usable is `done.pongReceivedFrom` (`:735`), the challenger's by construction. Once
/// the handshake is done the work is gone: later pongs are ordinary refresh pongs, which
/// `endpoint.handlePongConnLocked` matches by transaction id alone
/// (`wgengine/magicsock/endpoint.go:1917`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayBinding {
    /// No challenge has been answered yet, so no address is bound to this handshake: nothing
    /// arriving on the endpoint is the handshake's own.
    Unanswered,
    /// The handshake is outstanding and bound to the address whose challenge it answered. Only a
    /// relayed ping or pong from that address is this handshake's.
    Handshake(SocketAddr),
    /// A pong has confirmed a path, so the handshake is over and does not run again for this
    /// endpoint — a fresh allocation is what starts a new one. Holds whether or not the confirmed
    /// address's trust has since lapsed: a lapsed path is refreshed by ping/pong, not re-bound.
    Confirmed,
}

/// A relay `addr:port` a relayed pong has confirmed.
#[derive(Debug, Clone, Copy)]
struct ConfirmedRelay {
    addr: SocketAddr,
    latency: Duration,
    confirmed_at: Instant,
    trust_until: Instant,
    gso_disabled: bool,
}

/// One peer's relay endpoint and the handshake/liveness state for it.
#[derive(Debug)]
pub(crate) struct RelayPath {
    /// The endpoint the peer advertised.
    pub(crate) endpoint: RelayServerEndpoint,
    /// The peer disco key that originated this handshake. This can be the peer's `inactive_disco`
    /// key while the slot itself is stored under the active key (`by_peer` owner).
    pub(crate) peer_disco: DiscoPublicKey,
    /// The handshake generation we put in our bind message. Non-zero, per upstream ("clients must
    /// set a new, nonzero value at the start of every handshake").
    pub(crate) generation: u32,
    /// How far the handshake has got.
    pub(crate) state: HandshakeState,
    /// Relayed pings awaiting a pong: transaction id → (address sent to, when).
    in_flight: HashMap<TxId, (SocketAddr, Instant)>,
    /// The confirmed relay address, if a pong has come back and its trust has not lapsed.
    confirmed: Option<ConfirmedRelay>,
    /// The relay address we answered a challenge from, if we have. This is where a retry ping goes
    /// while the endpoint is handshook-but-unconfirmed: an endpoint may advertise several
    /// addresses, and only the one that challenged us is known to be live. It is also what the
    /// outstanding handshake is *bound* to — see [`binding`](Self::binding).
    answered_addr: Option<SocketAddr>,
    /// Cached Geneve-encapsulated `0x06` `BindUdpRelayEndpointAnswer` datagram retained while the
    /// slot is in `AnswerSent` and unconfirmed so retry ticks can re-deliver a lost answer packet
    /// (`[M-12]`); cleared once the first relayed `Pong` confirms the slot.
    cached_bind_answer: Option<Vec<u8>>,
    /// Rolling EWMA RTT + 8-probe delivery bitmap for this relay endpoint.
    quality: ProbeQuality,
    /// Set whenever a ping to the active/answered relay target expires past `RELAY_PING_TIMEOUT`
    /// and cleared on the next confirming pong, so `server_health_for_peer` recognizes stalled
    /// slots even after `note_ping_sent` has pruned the timed-out entry from `in_flight`.
    last_probe_timed_out: bool,
    /// Timestamp of the most recent on-demand wake attempt selected by `dormant_slots_for_wake`,
    /// throttling retry wake probes even if a local send failure cancelled the in-flight entry.
    last_wake_attempt_at: Option<Instant>,
    /// When this `RelayPath` entry was installed (used to bound simultaneous cross-server
    /// handshake tie-breaking).
    created_at: Instant,
}

impl RelayPath {
    /// Start tracking a freshly-advertised endpoint, in the `BindSent` state.
    #[cfg(test)]
    pub(crate) fn new(endpoint: RelayServerEndpoint, generation: u32) -> Self {
        Self::new_at(endpoint, generation, Instant::now())
    }

    /// Start tracking a freshly-advertised endpoint as of `now`, in the `BindSent` state.
    #[cfg(test)]
    pub(crate) fn new_at(endpoint: RelayServerEndpoint, generation: u32, now: Instant) -> Self {
        let peer_disco = endpoint.server_disco;
        Self::new_at_for(endpoint, generation, now, peer_disco)
    }

    /// Start tracking an endpoint whose handshake belongs to `peer_disco`, as of `now`.
    pub(crate) fn new_at_for(
        endpoint: RelayServerEndpoint,
        generation: u32,
        now: Instant,
        peer_disco: DiscoPublicKey,
    ) -> Self {
        Self {
            endpoint,
            peer_disco,
            generation,
            state: HandshakeState::BindSent,
            in_flight: HashMap::new(),
            confirmed: None,
            answered_addr: None,
            cached_bind_answer: None,
            quality: ProbeQuality::default(),
            last_probe_timed_out: false,
            last_wake_attempt_at: None,
            created_at: now,
        }
    }

    /// Record that we answered a challenge from `addr` and are now waiting on the peer.
    ///
    /// This is the point upstream records `addrPortVNI{from, vni}` against the handshake, so it is
    /// also the point the handshake becomes bound to `addr`.
    pub(crate) fn note_answered(&mut self, addr: SocketAddr) {
        self.state = HandshakeState::AnswerSent;
        self.answered_addr = Some(crate::sock::canonical_socket_addr(addr));
    }

    pub(crate) fn note_answered_with_wire(&mut self, addr: SocketAddr, wire: Vec<u8>) {
        self.note_answered(addr);
        self.cached_bind_answer = Some(wire);
    }

    pub(crate) fn unconfirmed_bind_answer(&self) -> Option<&[u8]> {
        if self.confirmed.is_some() || self.state != HandshakeState::AnswerSent {
            return None;
        }
        self.cached_bind_answer.as_deref()
    }

    /// What this endpoint's handshake is bound to right now.
    pub(crate) fn binding(&self) -> RelayBinding {
        match (self.confirmed.is_some(), self.answered_addr) {
            (true, _) => RelayBinding::Confirmed,
            (false, Some(addr)) => RelayBinding::Handshake(addr),
            (false, None) => RelayBinding::Unanswered,
        }
    }

    /// Whether a relayed pong arriving from `from` is one this endpoint may consume.
    ///
    /// While the handshake is outstanding only the address it answered may answer it, which is
    /// upstream's rule: a relayed pong whose `(source, VNI)` is not the key the handshake was
    /// recorded under is discarded with "No outstanding work tied to this addrPortVNI", and the
    /// path that upstream then makes usable is the challenge's own source by construction. Without
    /// this a pong that merely carried a valid transaction id could confirm a path at an address
    /// that never challenged this node.
    ///
    /// Once a path is confirmed the handshake is over and refresh pongs are matched by transaction
    /// id alone, exactly as `endpoint.handlePongConnLocked` does: a relay server may legitimately
    /// answer from a port other than the one it listens on, and nothing is ever sent to a pong's
    /// source.
    ///
    /// Call this *before* [`note_pong`](Self::note_pong) rather than folding it in: a pong that is
    /// not this handshake's must not consume the transaction id of a ping still waiting for its
    /// real answer.
    pub(crate) fn accepts_pong_from(&self, from: SocketAddr) -> bool {
        match self.binding() {
            RelayBinding::Confirmed => true,
            RelayBinding::Handshake(addr) => addr == from,
            RelayBinding::Unanswered => false,
        }
    }

    /// Record a relayed ping we just sent, so its pong is recognized as solicited.
    ///
    /// Returns `false` (and records nothing) when [`MAX_RELAY_PINGS_IN_FLIGHT`] pings are already
    /// outstanding after pruning the timed-out ones — the caller must then not send. Dropping the
    /// *new* ping rather than evicting an old one is the fail-safe choice: it keeps a ping-storm
    /// bounded without invalidating a probe that may still be answered.
    pub(crate) fn note_ping_sent(&mut self, tx_id: TxId, to: SocketAddr, now: Instant) -> bool {
        let to = crate::sock::canonical_socket_addr(to);
        let confirmed_snap = self.confirmed;
        let answered_addr = self.answered_addr;
        let quality = &mut self.quality;
        let last_probe_timed_out = &mut self.last_probe_timed_out;
        self.in_flight.retain(|_, (addr, sent)| {
            let alive = now.saturating_duration_since(*sent) < RELAY_PING_TIMEOUT;
            let matches_target = match confirmed_snap {
                Some(c) => *addr == c.addr,
                None => Some(*addr) == answered_addr,
            };
            if !alive
                && matches_target
                && confirmed_snap.is_none_or(|c| *sent > c.confirmed_at)
            {
                quality.record_loss();
                *last_probe_timed_out = true;
            }
            alive
        });
        if self.in_flight.len() >= MAX_RELAY_PINGS_IN_FLIGHT {
            return false;
        }
        self.in_flight.insert(tx_id, (to, now));
        true
    }

    /// Drop an in-flight probe record when sealing or sending the ping failed locally, so a
    /// message that never left does not occupy the bounded in-flight table.
    pub(crate) fn cancel_ping(&mut self, tx_id: &TxId) {
        self.in_flight.remove(tx_id);
    }

    /// Drop an in-flight probe record after a local OS send failure (`Err(e)`), marking a
    /// post-expiry `warm-standby` slot stalled when the failed probe targeted its confirmed
    /// `c.addr` so an unreachable primary relay immediately fails over to backup relays instead of
    /// staying `healthy_or_inflight` for `steady_state_lifetime`.
    pub(crate) fn cancel_ping_on_send_error(&mut self, tx_id: &TxId, now: Instant) -> bool {
        let Some((to, _)) = self.in_flight.remove(tx_id) else {
            return false;
        };
        if self.is_warm_standby(now) && self.confirmed.is_some_and(|c| to == c.addr) {
            self.last_probe_timed_out = true;
            true
        } else {
            false
        }
    }

    /// Consume a relayed pong. Returns the address the matching ping was **sent to** and the
    /// round-trip latency when `tx_id` matched a ping we sent through this endpoint, and marks
    /// that address confirmed and trusted unless a better one is already held.
    ///
    /// The transaction id is single-use (removed on match), so a replayed pong confirms nothing.
    /// The address we sent to is what gets confirmed, because that is the address we must send
    /// through; the peer's own address never appears here.
    ///
    /// The returned address is what lets the caller tell a winning pong from a losing one: compare
    /// it against [`usable`](Self::usable) and they differ exactly when a rival address answered
    /// and the incumbent was kept. A latency alone cannot express that, and the caller acts on the
    /// difference — the pong's source only describes the path it came over, so it must not be
    /// attributed to a path that is not the one carrying data.
    pub(crate) fn note_pong(
        &mut self,
        tx_id: TxId,
        now: Instant,
    ) -> Option<(SocketAddr, Duration)> {
        let (to, sent) = self.in_flight.remove(&tx_id)?;
        let to = crate::sock::canonical_socket_addr(to);
        let latency = now.saturating_duration_since(sent);
        match self.confirmed.filter(|c| c.trust_until > now) {
            // A pong from a *different*, no-faster address of the same endpoint is a rival: it
            // neither takes over nor refreshes the address currently in use. (The direct path
            // holds the same rule — a rival pong must not extend the trust of the held best, or a
            // dead best would be kept alive by a live rival.) An expired incumbent is ignored so
            // it cannot block a slower rival from taking over after trust lapses.
            Some(c) if c.addr != to && latency >= c.latency => {}
            // Otherwise this address becomes (or stays) the one in use: the first to answer, a
            // faster rival, or the same address re-confirming and refreshing its trust.
            _ => {
                let preserve_gso_disabled = self.confirmed.is_some_and(|c| {
                    crate::sock::canonical_socket_addr(c.addr)
                        == crate::sock::canonical_socket_addr(to)
                        && c.gso_disabled
                });
                self.confirmed = Some(ConfirmedRelay {
                    addr: to,
                    latency,
                    confirmed_at: now,
                    trust_until: now + TRUST_DURATION,
                    gso_disabled: preserve_gso_disabled,
                });
                self.answered_addr = Some(to);
                self.cached_bind_answer = None;
                self.last_probe_timed_out = false;
                self.last_wake_attempt_at = None;
                self.quality.record_pong(latency);
            }
        }
        Some((to, latency))
    }

    /// The confirmed relay address and VNI, if one is confirmed and still trusted.
    ///
    /// `None` once trust lapses, exactly like the direct path: the caller then keeps the peer on
    /// DERP rather than pushing data at a relay that may have dropped the binding.
    pub(crate) fn usable(&self, now: Instant) -> Option<(SocketAddr, u32)> {
        let c = self.confirmed?;
        (c.trust_until > now).then_some((c.addr, self.endpoint.vni))
    }

    /// Whether `UDP_SEGMENT` (UDP GSO) has been disabled on the currently confirmed `addr`.
    pub(crate) fn confirmed_gso_disabled(&self, addr: SocketAddr) -> bool {
        let target = crate::sock::canonical_socket_addr(addr);
        self.confirmed.is_some_and(|c| {
            crate::sock::canonical_socket_addr(c.addr) == target && c.gso_disabled
        })
    }

    /// Mark `UDP_SEGMENT` (UDP GSO) disabled or enabled on the confirmed `addr`.
    pub(crate) fn set_confirmed_gso_disabled(&mut self, addr: SocketAddr, disabled: bool) {
        let target = crate::sock::canonical_socket_addr(addr);
        if let Some(ref mut c) = self.confirmed
            && crate::sock::canonical_socket_addr(c.addr) == target
        {
            c.gso_disabled = disabled;
        }
    }

    /// The last measured relayed round-trip latency, if the path is confirmed.
    pub(crate) fn latency(&self) -> Option<Duration> {
        Some(self.confirmed?.latency)
    }

    /// Rolling probe quality metrics (`ProbeQuality`), if the relay path is currently trusted.
    pub(crate) fn usable_quality(&self, now: Instant) -> Option<ProbeQuality> {
        self.usable(now)?;
        Some(self.quality)
    }

    /// Unfiltered rolling probe quality metrics (`ProbeQuality`) for diagnostics and racing.
    pub(crate) fn raw_quality(&self) -> ProbeQuality {
        self.quality
    }

    /// Confirmed or answered target address for diagnostics, if any.
    pub(crate) fn active_or_answered_addr(&self) -> Option<SocketAddr> {
        self.confirmed.map(|c| c.addr).or(self.answered_addr)
    }

    /// Whether this slot has ever been confirmed by a peer `Pong`.
    pub(crate) fn has_confirmed_record(&self) -> bool {
        self.confirmed.is_some()
    }

    fn matches_confirmed_target(&self, c: &ConfirmedRelay, to: SocketAddr) -> bool {
        let _ = self;
        to == c.addr
    }

    /// Unweighted 2-hop virtual latency score (`ewma_rtt_ms + loss_pct * 6`) once confirmed and
    /// trusted as of `now`.
    pub(crate) fn two_hop_score_ms(&self, now: Instant) -> Option<u64> {
        self.usable_quality(now)?
            .effective_score_ms(DEFAULT_DIRECT_COST_PERMILLE, 0)
    }

    /// Composite `(server_disco, vni)` identity uniquely naming this slot within a peer's table.
    pub(crate) fn slot_key(&self) -> RelaySlotKey {
        (self.endpoint.server_disco, self.endpoint.vni)
    }

    /// Age since this `RelayPath` slot was installed.
    pub(crate) fn age(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.created_at)
    }

    /// RTT-adaptive wake-up deadline (`4 * rtt`, clamped to `[400ms, 1200ms]`) before an
    /// unanswered post-expiry wake probe classifies this warm VNI as stalled for re-allocation.
    pub(crate) fn warm_wake_grace(&self) -> Duration {
        let base_rtt = self
            .quality
            .ewma_rtt()
            .or_else(|| self.confirmed.map(|c| c.latency));
        match base_rtt {
            Some(rtt) => rtt
                .saturating_mul(4)
                .clamp(MIN_WARM_WAKE_GRACE, MAX_WARM_WAKE_GRACE),
            None => DEFAULT_WARM_WAKE_GRACE,
        }
    }

    /// Whether this slot was previously confirmed, its `6.5s` client trust has lapsed, and its
    /// server-side `steady_state_lifetime` (`<= 600s`) has not yet expired.
    pub(crate) fn is_warm_standby(&self, now: Instant) -> bool {
        let Some(c) = self.confirmed else {
            return false;
        };
        if c.trust_until > now {
            return false;
        }
        let steady_cap = self
            .endpoint
            .steady_state_lifetime
            .min(MAX_RELAY_STEADY_STATE_LIFETIME);
        now.saturating_duration_since(c.trust_until) < steady_cap
    }

    /// Whether a previously confirmed slot whose client trust has lapsed has stalled on a
    /// pre-expiry refresh probe or a post-expiry wake probe that exceeded [`Self::warm_wake_grace`].
    pub(crate) fn is_warm_refresh_stalled(&self, now: Instant) -> bool {
        let Some(c) = self.confirmed else {
            return false;
        };
        if c.trust_until > now {
            return false;
        }
        let grace = self.warm_wake_grace();
        self.last_probe_timed_out
            || self.in_flight.values().any(|&(to, sent)| {
                self.matches_confirmed_target(&c, to)
                    && sent > c.confirmed_at
                    && (sent < c.trust_until || now.saturating_duration_since(sent) >= grace)
            })
    }

    /// Remaining sub-second wait inside [`Self::warm_wake_grace`] while a non-degraded warm VNI
    /// has an unanswered post-expiry wake ping in flight (`None` once answered, before any wake
    /// ping is sent, or as soon as `warm_wake_grace` expires).
    pub(crate) fn active_warm_wake_remaining(&self, now: Instant) -> Option<Duration> {
        if !self.is_warm_standby(now)
            || self.quality.is_relay_degraded()
            || self.is_warm_refresh_stalled(now)
        {
            return None;
        }
        let c = self.confirmed?;
        let grace = self.warm_wake_grace();
        self.in_flight
            .values()
            .filter(|&&(to, sent)| self.matches_confirmed_target(&c, to) && sent >= c.trust_until)
            .filter_map(|&(_, sent)| {
                let elapsed = now.saturating_duration_since(sent);
                (elapsed < grace)
                    .then(|| (grace - elapsed).max(Duration::from_millis(1)))
            })
            .min()
    }

    /// Whether a stale/stalled slot on the same `server_disco` may be superseded by a fresh
    /// allocation even when the relay server restarted and reset its `lamport_id`.
    fn is_dead_for_same_server_realloc(&self, now: Instant) -> bool {
        if self.usable(now).is_some() {
            return false;
        }
        match self.confirmed {
            Some(_) => {
                !self.is_warm_standby(now)
                    || self.quality.is_relay_degraded()
                    || self.is_warm_refresh_stalled(now)
            }
            None => self.age(now) >= RELAY_PING_TIMEOUT,
        }
    }

    /// Whether the path should be re-pinged now to keep (or regain) its trust.
    ///
    /// Unconfirmed-but-answered endpoints are re-pinged so a lost ping or pong does not strand the
    /// handshake; a confirmed one is re-pinged once it is within `refresh_lead` of expiry, on the
    /// same schedule as a direct best path.
    pub(crate) fn wants_ping(&self, now: Instant, refresh_lead: Duration) -> bool {
        match self.confirmed {
            Some(c) => c.trust_until.saturating_duration_since(now) <= refresh_lead,
            None => self.state == HandshakeState::AnswerSent,
        }
    }
}

/// Every peer's relay path slots (`<= MAX_RELAY_SLOTS_PER_PEER` distinct `server_disco`s per peer),
/// plus the reverse `(addr, VNI)` lookup the data path needs and per-peer incumbent hysteresis.
#[derive(Debug, Default)]
pub(crate) struct RelayPaths {
    by_peer: HashMap<DiscoPublicKey, Vec<RelayPath>>,
    /// `(relay addr, VNI)` → `(peer_disco, server_disco)`, so an inbound Geneve-wrapped WireGuard
    /// datagram can be attributed without opening anything while scoping address cleanup to the
    /// exact `(peer, server_disco, vni)` slot even if two distinct relay servers pick the same VNI.
    by_addr_vni: HashMap<(SocketAddr, u32), (DiscoPublicKey, DiscoPublicKey)>,
    /// `(server_disco, vni)` of the currently elected winning `RelayPath` for `peer`, applying
    /// [`RELAY_SWITCH_HYSTERESIS_MS`] anti-flap hysteresis across close 2-hop races.
    incumbent_slot: HashMap<DiscoPublicKey, RelaySlotKey>,
    /// Peers whose relay leg was usable on the last check, so `Some -> None` trust expiry wakes
    /// `path_confirmed_notify` without waiting for `RouteUpdater`'s 2s polling tick.
    had_usable_peers: std::collections::HashSet<DiscoPublicKey>,
}

/// Address trust tier for pre-AEAD UDP/Geneve Disco rate-limiting (`post-35f8b10` Slice 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PreAeadAddrTier {
    /// Exact `SocketAddr` matches an already AEAD-confirmed path (`reserve = 0`).
    ConfirmedAddr,
    /// Source IP matches an advertised/netmap/answered/confirmed candidate (`reserve = 2_048`).
    CandidateKnown,
    /// Unseen source IP (`reserve = 4_096` with soft budget, else `12_288`).
    Unknown,
}

impl RelayPaths {
    /// Install (or replace) a peer's relay path slot.
    ///
    /// - Same relay server (`endpoint.server_disco == slot.endpoint.server_disco`): ordered by
    ///   that server's monotonic `lamport_id`; an older or equal id is stale or duplicated.
    /// - Different relay server with `< MAX_RELAY_SLOTS_PER_PEER` slots occupied: installed in
    ///   parallel so both transit paths can complete their 3-way bind and race on true 2-hop RTT.
    /// - Different relay server with `MAX_RELAY_SLOTS_PER_PEER` slots already occupied: keeps the
    ///   stronger/winning slot intact and replaces the weaker non-incumbent slot (subject to
    ///   deterministic `server_disco` tie-breaking when all slots are simultaneous `< 3s`
    ///   unconfirmed handshakes).
    #[cfg(test)]
    pub(crate) fn insert(
        &mut self,
        peer: DiscoPublicKey,
        endpoint: RelayServerEndpoint,
        generation: u32,
    ) -> bool {
        self.insert_at(peer, endpoint, generation, Instant::now())
    }

    #[cfg(test)]
    pub(crate) fn insert_at(
        &mut self,
        peer: DiscoPublicKey,
        endpoint: RelayServerEndpoint,
        generation: u32,
        now: Instant,
    ) -> bool {
        self.insert_at_for(peer, peer, endpoint, generation, false, now)
    }

    #[cfg(test)]
    pub(crate) fn insert_solicited_at(
        &mut self,
        peer: DiscoPublicKey,
        endpoint: RelayServerEndpoint,
        generation: u32,
        now: Instant,
    ) -> bool {
        self.insert_at_for(peer, peer, endpoint, generation, true, now)
    }

    /// Install or replace a slot owned by `path_owner` whose handshake belongs to `peer_disco`.
    ///
    /// `is_solicited_alloc` is `true` ONLY when handling an AEAD-authenticated `0x09`
    /// `AllocateUDPRelayEndpointResponse` from `endpoint.server_disco` that matched and consumed a
    /// single-use `generation` from our own `pending_by_gen` table (allowing recovery across a
    /// relay-server restart that reset `lamport_id`). Unsolicited peer-pushed `0x07`
    /// `CallMeMaybeVia` frames pass `false` and enforce strict monotonic `lamport_id` progression.
    pub(crate) fn insert_at_for(
        &mut self,
        peer: DiscoPublicKey,
        peer_disco: DiscoPublicKey,
        endpoint: RelayServerEndpoint,
        generation: u32,
        is_solicited_alloc: bool,
        now: Instant,
    ) -> bool {
        if endpoint.vni == 0 || endpoint.vni > 0x00FF_FFFF {
            return false;
        }
        // On any honest relay server, a VNI is allocated exclusively to one 2-peer `client_disco`
        // pair (`[us, peer]`). Refuse cross-peer `(server_disco, vni)` collisions after pruning
        // expired slots so another peer can never squat or hijack an active `(server_disco, vni)`.
        let conflicting_peers: Vec<DiscoPublicKey> = self
            .by_peer
            .iter()
            .filter(|(other_peer, slots)| {
                **other_peer != peer
                    && slots.iter().any(|s| {
                        s.endpoint.server_disco == endpoint.server_disco
                            && s.endpoint.vni == endpoint.vni
                    })
            })
            .map(|(other_peer, _)| *other_peer)
            .collect();
        for other_peer in conflicting_peers {
            self.prune_stale_slots_for_peer(&other_peer, now);
            if self.by_peer.get(&other_peer).is_some_and(|slots| {
                slots.iter().any(|s| {
                    s.endpoint.server_disco == endpoint.server_disco
                        && s.endpoint.vni == endpoint.vni
                })
            }) {
                return false;
            }
        }

        if let Some(existing_idx) = self.by_peer.get(&peer).and_then(|slots| {
            slots
                .iter()
                .position(|s| s.endpoint.server_disco == endpoint.server_disco)
        }) {
            let old_key = {
                let Some(slots) = self.by_peer.get(&peer) else {
                    return false;
                };
                let existing = &slots[existing_idx];
                if endpoint.lamport_id <= existing.endpoint.lamport_id {
                    let can_replace_dead = is_solicited_alloc
                        && generation != 0
                        && generation != existing.generation
                        && existing.is_dead_for_same_server_realloc(now);
                    if !can_replace_dead {
                        return false;
                    }
                }
                existing.slot_key()
            };
            self.forget_slot_addrs(&peer, &old_key.0, old_key.1);
            if self.incumbent_slot.get(&peer) == Some(&old_key) {
                self.incumbent_slot.remove(&peer);
            }
            if let Some(slots) = self.by_peer.get_mut(&peer) {
                slots[existing_idx] = RelayPath::new_at_for(endpoint, generation, now, peer_disco);
            }
            return true;
        }

        let cur_len = self.by_peer.get(&peer).map_or(0, Vec::len);
        if cur_len < MAX_RELAY_SLOTS_PER_PEER {
            self.by_peer
                .entry(peer)
                .or_default()
                .push(RelayPath::new_at_for(endpoint, generation, now, peer_disco));
            return true;
        }

        // All slots occupied by distinct relay servers: pick the weakest non-winning slot as victim.
        let best_key = self.best_usable(&peer, now).map(RelayPath::slot_key);
        let (victim_idx, victim_key, reject_tiebreak) = {
            let Some(slots) = self.by_peer.get(&peer) else {
                return false;
            };
            let all_fresh_unconfirmed = slots.iter().all(|s| {
                s.confirmed.is_none() && s.age(now) < CROSS_SERVER_HANDSHAKE_TIEBREAK_WINDOW
            });
            let Some((v_idx, v_slot)) = slots
                .iter()
                .enumerate()
                .min_by_key(|(_, s)| slot_strength_key(s, best_key, now))
            else {
                return false;
            };
            let reject =
                all_fresh_unconfirmed && endpoint.server_disco < v_slot.endpoint.server_disco;
            (v_idx, v_slot.slot_key(), reject)
        };
        if reject_tiebreak {
            return false;
        }
        self.forget_slot_addrs(&peer, &victim_key.0, victim_key.1);
        if self.incumbent_slot.get(&peer) == Some(&victim_key) {
            self.incumbent_slot.remove(&peer);
        }
        if let Some(slots) = self.by_peer.get_mut(&peer) {
            slots[victim_idx] = RelayPath::new_at_for(endpoint, generation, now, peer_disco);
        }
        true
    }

    /// The peer whose relay handshake is with `server_disco` on `vni`, if any.
    #[cfg(test)]
    pub(crate) fn peer_for_server(
        &self,
        server_disco: &DiscoPublicKey,
        vni: u32,
    ) -> Option<DiscoPublicKey> {
        self.by_peer
            .iter()
            .find(|(_, slots)| {
                slots.iter().any(|path| {
                    path.endpoint.server_disco == *server_disco && path.endpoint.vni == vni
                })
            })
            .map(|(peer, _)| *peer)
    }

    /// Whether an active relay slot exists on `vni` expecting a disco frame sealed by `sender`
    /// (`server_disco` when `control` is true, or `peer` when `control` is false), and whether
    /// `from_ip` (canonicalized) matches any advertised, answered, or confirmed endpoint of a
    /// matching slot on `vni`, so spoofed off-path floods cannot drain that sender's pre-AEAD
    /// isolation bucket against its real relay path. Checked BEFORE running
    /// X25519/XSalsa20-Poly1305 decryption (`[M-10]`).
    pub(crate) fn expects_disco_sender_from(
        &self,
        vni: u32,
        control: bool,
        path_owner: &DiscoPublicKey,
        sender: &DiscoPublicKey,
        from: SocketAddr,
        now: Instant,
    ) -> (bool, PreAeadAddrTier) {
        let from_ip = from.ip().to_canonical();
        let from_canon = SocketAddr::new(from_ip, from.port());
        let slot_has_ip = |p: &RelayPath| {
            p.endpoint
                .addr_ports
                .iter()
                .any(|a| a.ip().to_canonical() == from_ip)
                || p.answered_addr
                    .is_some_and(|a| a.ip().to_canonical() == from_ip)
                || p.confirmed
                    .is_some_and(|c| c.addr.ip().to_canonical() == from_ip)
        };
        let slot_expired = |p: &RelayPath| {
            let bind_cap = p.endpoint.bind_lifetime.min(MAX_RELAY_BIND_LIFETIME);
            let steady_cap = p
                .endpoint
                .steady_state_lifetime
                .min(MAX_RELAY_STEADY_STATE_LIFETIME);
            match p.confirmed {
                Some(c) if c.trust_until <= now => {
                    now.saturating_duration_since(c.trust_until) >= steady_cap
                }
                None => p.age(now) >= bind_cap,
                Some(_) => false,
            }
        };
        let slot_confirmed_exact = |p: &RelayPath| {
            p.confirmed.is_some_and(|c| {
                c.trust_until > now
                    && SocketAddr::new(c.addr.ip().to_canonical(), c.addr.port()) == from_canon
            })
        };
        let mut expects = false;
        let mut tier = PreAeadAddrTier::Unknown;
        if control {
            for slots in self.by_peer.values() {
                for p in slots {
                    if p.endpoint.vni == vni
                        && p.endpoint.server_disco == *sender
                        && !slot_expired(p)
                    {
                        expects = true;
                        if slot_confirmed_exact(p) {
                            return (true, PreAeadAddrTier::ConfirmedAddr);
                        }
                        if slot_has_ip(p) {
                            tier = PreAeadAddrTier::CandidateKnown;
                        }
                    }
                }
            }
        } else if let Some(slots) = self.by_peer.get(path_owner) {
            for p in slots {
                if p.endpoint.vni == vni && p.peer_disco == *sender && !slot_expired(p) {
                    expects = true;
                    if slot_confirmed_exact(p) {
                        return (true, PreAeadAddrTier::ConfirmedAddr);
                    }
                    if slot_has_ip(p) {
                        tier = PreAeadAddrTier::CandidateKnown;
                    }
                }
            }
        }
        (expects, tier)
    }

    /// The peer a Geneve-wrapped datagram from `addr` on `vni` belongs to.
    pub(crate) fn peer_for_addr(&self, addr: SocketAddr, vni: u32) -> Option<DiscoPublicKey> {
        let addr = crate::sock::canonical_socket_addr(addr);
        self.by_addr_vni.get(&(addr, vni)).map(|(peer, _)| *peer)
    }

    /// Read-only access to all tracked relay slots for `peer`.
    pub(crate) fn slots(&self, peer: &DiscoPublicKey) -> &[RelayPath] {
        self.by_peer.get(peer).map_or(&[], Vec::as_slice)
    }

    /// Whether `UDP_SEGMENT` (UDP GSO) has been disabled for `(peer, vni, addr)`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn is_relay_gso_disabled(
        &self,
        peer: &DiscoPublicKey,
        vni: u32,
        addr: SocketAddr,
    ) -> bool {
        self.by_peer.get(peer).is_some_and(|slots| {
            slots
                .iter()
                .any(|s| s.endpoint.vni == vni && s.confirmed_gso_disabled(addr))
        })
    }

    /// Record whether `UDP_SEGMENT` (UDP GSO) failed on `(peer, vni, addr)`.
    pub(crate) fn set_relay_gso_disabled(
        &mut self,
        peer: &DiscoPublicKey,
        vni: u32,
        addr: SocketAddr,
        disabled: bool,
    ) {
        if let Some(slots) = self.by_peer.get_mut(peer) {
            for slot in slots {
                if slot.endpoint.vni == vni {
                    slot.set_confirmed_gso_disabled(addr, disabled);
                }
            }
        }
    }

    /// Exact slot lookup by composite `(peer, server_disco, vni)`.
    pub(crate) fn get_slot(
        &self,
        peer: &DiscoPublicKey,
        server_disco: &DiscoPublicKey,
        vni: u32,
    ) -> Option<&RelayPath> {
        self.by_peer
            .get(peer)?
            .iter()
            .find(|p| p.endpoint.server_disco == *server_disco && p.endpoint.vni == vni)
    }

    /// Exact mutable slot lookup by composite `(peer, server_disco, vni)`.
    pub(crate) fn get_slot_mut(
        &mut self,
        peer: &DiscoPublicKey,
        server_disco: &DiscoPublicKey,
        vni: u32,
    ) -> Option<&mut RelayPath> {
        self.by_peer
            .get_mut(peer)?
            .iter_mut()
            .find(|p| p.endpoint.server_disco == *server_disco && p.endpoint.vni == vni)
    }

    /// Disambiguated slot lookup for an inbound relayed `Ping` from `from` on `vni`: prefers a
    /// slot whose confirmed/answered address matches `from`, then advertised `addr_ports`, before
    /// falling back to VNI.
    pub(crate) fn get_for_inbound_ping(
        &self,
        path_owner: &DiscoPublicKey,
        peer_disco: &DiscoPublicKey,
        from: SocketAddr,
        vni: u32,
    ) -> Option<(&RelayPath, DiscoPublicKey)> {
        let slots = self.by_peer.get(path_owner)?;
        let match_slot = |p: &RelayPath| p.endpoint.vni == vni && p.peer_disco == *peer_disco;
        let by_bound = slots.iter().find(|p| {
            match_slot(p)
                && (p.confirmed.is_some_and(|c| c.addr == from) || p.answered_addr == Some(from))
        });
        let found = by_bound
            .or_else(|| {
                slots
                    .iter()
                    .find(|p| match_slot(p) && p.endpoint.addr_ports.contains(&from))
            })
            .or_else(|| slots.iter().find(|p| match_slot(p)))?;
        Some((found, found.endpoint.server_disco))
    }

    /// Whether an inbound relayed `Pong` matches a pending in-flight `tx_id` on `vni` (`[H-08]`).
    pub(crate) fn has_solicited_pong(
        &self,
        path_owner: &DiscoPublicKey,
        peer_disco: &DiscoPublicKey,
        tx_id: &TxId,
        from: SocketAddr,
        vni: u32,
    ) -> bool {
        self.by_peer.get(path_owner).is_some_and(|slots| {
            slots.iter().any(|p| {
                p.endpoint.vni == vni
                    && p.peer_disco == *peer_disco
                    && p.in_flight.contains_key(tx_id)
                    && p.accepts_pong_from(from)
            })
        })
    }

    /// Disambiguated mutable slot lookup for an inbound relayed `Pong` with `tx_id` from `from` on
    /// `vni`: matches the exact slot holding `tx_id` in `in_flight` first so colliding VNIs across
    /// two distinct relay servers can never steal or discard each other's pongs.
    pub(crate) fn get_for_inbound_pong_mut(
        &mut self,
        path_owner: &DiscoPublicKey,
        peer_disco: &DiscoPublicKey,
        tx_id: &TxId,
        from: SocketAddr,
        vni: u32,
    ) -> Option<&mut RelayPath> {
        let slots = self.by_peer.get_mut(path_owner)?;
        let idx = slots
            .iter()
            .position(|p| {
                p.endpoint.vni == vni
                    && p.peer_disco == *peer_disco
                    && p.in_flight.contains_key(tx_id)
            })
            .or_else(|| {
                slots.iter().position(|p| {
                    p.endpoint.vni == vni
                        && p.peer_disco == *peer_disco
                        && (p.confirmed.is_some_and(|c| c.addr == from)
                            || p.answered_addr == Some(from))
                })
            })
            .or_else(|| {
                slots.iter().position(|p| {
                    p.endpoint.vni == vni
                        && p.peer_disco == *peer_disco
                        && p.endpoint.addr_ports.contains(&from)
                })
            })
            .or_else(|| {
                slots
                    .iter()
                    .position(|p| p.endpoint.vni == vni && p.peer_disco == *peer_disco)
            })?;
        Some(&mut slots[idx])
    }

    /// Slot lookup by `(peer, vni)` for unit tests and single-VNI helpers.
    #[cfg(test)]
    pub(crate) fn get_by_vni(&self, peer: &DiscoPublicKey, vni: u32) -> Option<&RelayPath> {
        self.by_peer
            .get(peer)?
            .iter()
            .find(|p| p.endpoint.vni == vni)
    }

    /// Mutable slot lookup by `(peer, vni)` for unit tests.
    #[cfg(test)]
    pub(crate) fn get_by_vni_mut(
        &mut self,
        peer: &DiscoPublicKey,
        vni: u32,
    ) -> Option<&mut RelayPath> {
        self.by_peer
            .get_mut(peer)?
            .iter_mut()
            .find(|p| p.endpoint.vni == vni)
    }

    /// Evaluate which currently usable (`confirmed` & trusted as of `now`) `RelayPath` slot wins
    /// for `peer`, applying [`RELAY_SWITCH_HYSTERESIS_MS`] incumbent stickiness and deterministic
    /// `server_disco` tie-breaking when 2-hop scores are equal.
    pub(crate) fn best_usable(&self, peer: &DiscoPublicKey, now: Instant) -> Option<&RelayPath> {
        let slots = self.by_peer.get(peer)?;
        let incumbent = self.incumbent_slot.get(peer).copied();
        let mut winner: Option<(&RelayPath, u64)> = None;
        for slot in slots {
            let Some(score) = slot.two_hop_score_ms(now) else {
                continue;
            };
            match winner {
                None => winner = Some((slot, score)),
                Some((cur, cur_score)) => {
                    let cur_is_inc = incumbent == Some(cur.slot_key());
                    let new_is_inc = incumbent == Some(slot.slot_key());
                    let take_new = if cur_is_inc && !new_is_inc {
                        score.saturating_add(RELAY_SWITCH_HYSTERESIS_MS) < cur_score
                    } else if new_is_inc && !cur_is_inc {
                        score <= cur_score.saturating_add(RELAY_SWITCH_HYSTERESIS_MS)
                    } else if score != cur_score {
                        score < cur_score
                    } else {
                        slot.endpoint.server_disco > cur.endpoint.server_disco
                    };
                    if take_new {
                        winner = Some((slot, score));
                    }
                }
            }
        }
        winner.map(|(slot, _)| slot)
    }

    /// Elect and record the winning usable `RelayPath` slot for `peer` as of `now`, updating
    /// `incumbent_slot` hysteresis state and pruning expired loser/stalled slots.
    pub(crate) fn select_best_usable(
        &mut self,
        peer: &DiscoPublicKey,
        now: Instant,
    ) -> Option<&RelayPath> {
        self.prune_stale_slots_for_peer(peer, now);
        let chosen_key = self.best_usable(peer, now).map(RelayPath::slot_key);
        match chosen_key {
            Some(skey) => {
                self.incumbent_slot.insert(*peer, skey);
                self.get_slot(peer, &skey.0, skey.1)
            }
            None => {
                self.incumbent_slot.remove(peer);
                None
            }
        }
    }

    /// `(server_disco, vni)` of `peer`'s settled healthy winner (`>= 2` pongs and
    /// `!is_relay_degraded()`), if any.
    fn settled_winner_slot(&self, peer: &DiscoPublicKey, now: Instant) -> Option<RelaySlotKey> {
        let w = self.best_usable(peer, now)?;
        let q = w.usable_quality(now)?;
        (q.sample_count() >= 2 && !q.is_relay_degraded()).then_some(w.slot_key())
    }

    /// Prune expired quieted loser slots and long-expired unconfirmed/lapsed slots across all peers.
    pub(crate) fn prune_stale_slots(&mut self, now: Instant) {
        let peers: Vec<DiscoPublicKey> = self.by_peer.keys().copied().collect();
        for peer in peers {
            self.prune_stale_slots_for_peer(&peer, now);
        }
    }

    /// Prune stale slots for one `peer` keyed by `(server_disco, vni)`:
    /// - Confirmed non-degraded runner-up slots whose `6.5s` client `trust_until` lapsed while
    ///   quieted behind a settled winner are intentionally **retained dormant** up to
    ///   `steady_state_lifetime` (`<= 600s`, matching `UdpRelayServer` VNI retention) so that if
    ///   the winner suddenly degrades, [`Self::wanting_ping`] wakes the already-bound runner-up VNI
    ///   in 1 UDP RTT without waiting for DERP re-allocation or a 3-way Geneve re-bind.
    /// - Unconfirmed slots older than `bind_lifetime` (`<= 60s`) and lapsed confirmed slots
    ///   `>= steady_state_lifetime` (`<= 600s`) past `trust_until` are reclaimed once the
    ///   server-side bind or steady-state session window has expired.
    pub(crate) fn prune_stale_slots_for_peer(&mut self, peer: &DiscoPublicKey, now: Instant) {
        let Some(slots) = self.by_peer.get(peer) else {
            return;
        };
        let mut evict_keys: Vec<RelaySlotKey> = Vec::new();
        for slot in slots {
            let bind_cap = slot.endpoint.bind_lifetime.min(MAX_RELAY_BIND_LIFETIME);
            let steady_cap = slot
                .endpoint
                .steady_state_lifetime
                .min(MAX_RELAY_STEADY_STATE_LIFETIME);
            let should_evict = match slot.confirmed {
                Some(c) if c.trust_until <= now => {
                    now.saturating_duration_since(c.trust_until) >= steady_cap
                }
                None => slot.age(now) >= bind_cap,
                Some(_) => false,
            };
            if should_evict {
                evict_keys.push(slot.slot_key());
            }
        }
        if evict_keys.is_empty() {
            return;
        }
        for &(srv, vni) in &evict_keys {
            self.forget_slot_addrs(peer, &srv, vni);
            if self.incumbent_slot.get(peer) == Some(&(srv, vni)) {
                self.incumbent_slot.remove(peer);
            }
        }
        let remove_peer = if let Some(slots) = self.by_peer.get_mut(peer) {
            slots.retain(|s| !evict_keys.contains(&s.slot_key()));
            slots.is_empty()
        } else {
            false
        };
        if remove_peer {
            self.incumbent_slot.remove(peer);
            self.by_peer.remove(peer);
        }
    }

    /// Resolve the owning active disco key for an inbound `0x05` `BindUdpRelayEndpointChallenge`,
    /// including slots carried across a disco key rotation where the server still echoes the
    /// pre-rotation `remote_key` (`[M-04]`).
    pub(crate) fn resolve_challenge_owner(
        &self,
        remote_key: &DiscoPublicKey,
        server: &DiscoPublicKey,
        vni: u32,
    ) -> Option<DiscoPublicKey> {
        if self.get_slot(remote_key, server, vni).is_some() {
            return Some(*remote_key);
        }
        self.by_peer.iter().find_map(|(&owner, slots)| {
            slots
                .iter()
                .any(|s| {
                    s.endpoint.server_disco == *server
                        && s.endpoint.vni == vni
                        && (s.peer_disco == *remote_key
                            || s.endpoint.client_disco.contains(remote_key))
                })
                .then_some(owner)
        })
    }

    /// Re-key relay path slots, incumbent hysteresis, and reverse `(addr, VNI)` attributions
    /// when a peer rotates from `previous` to `current` (`[M-09]`, `[M-04]`).
    pub(crate) fn rekey_peer(&mut self, previous: &DiscoPublicKey, current: &DiscoPublicKey) {
        if previous == current {
            return;
        }
        let mut moved_keys: Vec<RelaySlotKey> = Vec::new();
        let mut dropped_keys: Vec<RelaySlotKey> = Vec::new();
        if let Some(prev_slots) = self.by_peer.remove(previous) {
            let entry = self.by_peer.entry(*current).or_default();
            for mut slot in prev_slots {
                let key = slot.slot_key();
                // A slot whose handshake belongs to `previous` must have advertised `previous` in
                // its client pair; anything else is a torn re-key artifact that would pin a stale
                // key into `peer_disco`/`client_disco` forever. Drop it rather than carry the
                // mismatch forward (`Dual 2B-3`).
                if slot.peer_disco == *previous && !slot.endpoint.client_disco.contains(previous) {
                    dropped_keys.push(key);
                    continue;
                }
                if entry.len() < MAX_RELAY_SLOTS_PER_PEER
                    && !entry
                        .iter()
                        .any(|s| s.endpoint.server_disco == slot.endpoint.server_disco)
                {
                    if slot.peer_disco == *previous {
                        slot.peer_disco = *current;
                        // `client_disco` still names the advertised pair `{us, previous}`: keep
                        // it untouched so [`resolve_challenge_owner`] can still match a server
                        // challenge naming the old key after the rekey.
                    }
                    moved_keys.push(key);
                    entry.push(slot);
                } else {
                    dropped_keys.push(key);
                }
            }
        }
        if self.had_usable_peers.remove(previous) {
            self.had_usable_peers.insert(*current);
        }
        if let Some(inc) = self.incumbent_slot.remove(previous)
            && moved_keys.contains(&inc)
        {
            self.incumbent_slot.entry(*current).or_insert(inc);
        }
        self.by_addr_vni.retain(|&(_, vni), (owner, srv)| {
            if owner != previous {
                return true;
            }
            if moved_keys.contains(&(*srv, vni)) {
                *owner = *current;
                true
            } else {
                let _ = dropped_keys.contains(&(*srv, vni));
                false
            }
        });
    }

    /// Mutable access to `peer`'s primary/first relay slot (retained for single-slot unit tests).
    #[cfg(test)]
    pub(crate) fn get_mut(&mut self, peer: &DiscoPublicKey) -> Option<&mut RelayPath> {
        let best_key = self
            .best_usable(peer, Instant::now())
            .map(RelayPath::slot_key);
        if let Some((srv, vni)) = best_key {
            return self.get_slot_mut(peer, &srv, vni);
        }
        self.by_peer.get_mut(peer)?.first_mut()
    }

    /// Read-only access to `peer`'s best usable relay slot (or most recently preferred unconfirmed
    /// slot if none is confirmed yet).
    #[cfg(test)]
    pub(crate) fn get(&self, peer: &DiscoPublicKey) -> Option<&RelayPath> {
        let now = Instant::now();
        self.best_usable(peer, now).or_else(|| {
            self.by_peer
                .get(peer)?
                .iter()
                .max_by_key(|s| (s.state, s.endpoint.server_disco))
        })
    }

    /// Relay servers that currently hold a healthy (usable + non-degraded), fresh in-flight
    /// (`< RELAY_PING_TIMEOUT`), or genuinely dormant warm-standby slot for `peer`, vs servers
    /// whose slot for `peer` degraded or failed to answer refresh/wake-up probes.
    pub(crate) fn server_health_for_peer(
        &self,
        peer: &DiscoPublicKey,
        now: Instant,
    ) -> (Vec<DiscoPublicKey>, Vec<DiscoPublicKey>) {
        let mut healthy_or_inflight = Vec::new();
        let mut degraded_or_stalled = Vec::new();
        if let Some(slots) = self.by_peer.get(peer) {
            for slot in slots {
                let srv = slot.endpoint.server_disco;
                if let Some(q) = slot.usable_quality(now) {
                    if q.is_relay_degraded() {
                        degraded_or_stalled.push(srv);
                    } else {
                        healthy_or_inflight.push(srv);
                    }
                } else if slot.confirmed.is_none() && slot.age(now) < RELAY_PING_TIMEOUT {
                    healthy_or_inflight.push(srv);
                } else if slot.is_warm_standby(now) && !slot.quality.is_relay_degraded() {
                    // Distinguish a genuinely dormant/waking warm standby (no unanswered refresh
                    // ping sent prior to `c.trust_until`, and any post-expiry wake-up ping still
                    // within RTT-adaptive `warm_wake_grace`) from a slot whose refresh or wake-up
                    // ping went unanswered.
                    if slot.is_warm_refresh_stalled(now) {
                        degraded_or_stalled.push(srv);
                    } else {
                        healthy_or_inflight.push(srv);
                    }
                } else {
                    degraded_or_stalled.push(srv);
                }
            }
        }
        (healthy_or_inflight, degraded_or_stalled)
    }

    /// Zero-allocation predicate checking whether `peer` currently holds at least one degraded or
    /// stalled relay slot (matching the `degraded_or_stalled` partition of `server_health_for_peer`).
    pub(crate) fn has_degraded_or_stalled_slot(
        &self,
        peer: &DiscoPublicKey,
        now: Instant,
    ) -> bool {
        let Some(slots) = self.by_peer.get(peer) else {
            return false;
        };
        slots.iter().any(|slot| {
            if let Some(q) = slot.usable_quality(now) {
                q.is_relay_degraded()
            } else if slot.confirmed.is_none() && slot.age(now) < RELAY_PING_TIMEOUT {
                false
            } else if slot.is_warm_standby(now) && !slot.quality.is_relay_degraded() {
                slot.is_warm_refresh_stalled(now)
            } else {
                true
            }
        })
    }

    /// Relay servers currently holding a live (`usable(now).is_some()`) slot for `peer`.
    pub(crate) fn usable_servers_for_peer(
        &self,
        peer: &DiscoPublicKey,
        now: Instant,
    ) -> Vec<DiscoPublicKey> {
        self.by_peer
            .get(peer)
            .map(|slots| {
                slots
                    .iter()
                    .filter(|s| s.usable(now).is_some())
                    .map(|s| s.endpoint.server_disco)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Make `addrs` on `vni` attribute inbound datagrams to `peer` for `server_disco`'s slot
    /// (replacing any prior addresses recorded for that specific `(peer, server_disco, vni)` slot
    /// while refusing to overwrite any `(addr, vni)` entry actively owned by another peer or
    /// parallel racing server slot).
    pub(crate) fn set_confirmed_addrs(
        &mut self,
        peer: DiscoPublicKey,
        server_disco: DiscoPublicKey,
        addrs: impl IntoIterator<Item = SocketAddr>,
        vni: u32,
    ) {
        self.forget_slot_addrs(&peer, &server_disco, vni);
        for raw_addr in addrs {
            let addr = crate::sock::canonical_socket_addr(raw_addr);
            if addr.port() == 0
                || addr.ip().is_unspecified()
                || addr.ip().is_multicast()
                || crate::local_addrs::is_tailscale_ip(addr.ip())
            {
                continue;
            }
            if let Some(&(owner_peer, owner_srv)) = self.by_addr_vni.get(&(addr, vni))
                && (owner_peer != peer || owner_srv != server_disco)
                && self.get_slot(&owner_peer, &owner_srv, vni).is_some()
            {
                continue;
            }
            self.by_addr_vni.insert((addr, vni), (peer, server_disco));
        }
    }

    /// Clear all relay slots and `(addr, VNI)` attributions after the underlay socket rebinds to a
    /// new network/NAT mapping so server-side VNI bindings are freshly established from the new
    /// socket address.
    pub(crate) fn clear_on_rebind(&mut self) -> bool {
        let had_any = !self.had_usable_peers.is_empty() || !self.by_peer.is_empty();
        self.by_peer.clear();
        self.by_addr_vni.clear();
        self.incumbent_slot.clear();
        self.had_usable_peers.clear();
        had_any
    }

    /// Record that `peer` currently holds a confirmed, usable relay leg.
    pub(crate) fn mark_usable(&mut self, peer: DiscoPublicKey) {
        self.had_usable_peers.insert(peer);
    }

    /// Reconcile `had_usable_peers` against `best_usable(peer, now)` and return `true` if any
    /// peer's usable relay leg transitioned from `Some` to `None`.
    pub(crate) fn take_lapsed_usable(&mut self, now: Instant) -> bool {
        if self.had_usable_peers.is_empty() && self.by_peer.is_empty() {
            return false;
        }
        let mut lapsed = false;
        let prev_usable: Vec<DiscoPublicKey> = self.had_usable_peers.iter().copied().collect();
        for peer in prev_usable {
            if self.best_usable(&peer, now).is_none() {
                self.had_usable_peers.remove(&peer);
                lapsed = true;
            }
        }
        let all_peers: Vec<DiscoPublicKey> = self.by_peer.keys().copied().collect();
        for peer in all_peers {
            if self.best_usable(&peer, now).is_some() {
                self.had_usable_peers.insert(peer);
            }
        }
        lapsed
    }

    /// Single-peer `O(1)` variant of [`Self::take_lapsed_usable`] with zero `HashSet` allocations.
    pub(crate) fn take_lapsed_usable_for_peer(
        &mut self,
        peer: &DiscoPublicKey,
        now: Instant,
    ) -> bool {
        if self.best_usable(peer, now).is_some() {
            self.had_usable_peers.insert(*peer);
            false
        } else {
            self.had_usable_peers.remove(peer)
        }
    }

    /// Drop a peer's relay paths entirely (it left the netmap, or the caller is tearing it down).
    pub(crate) fn remove(&mut self, peer: &DiscoPublicKey) {
        self.forget_addrs(peer);
        self.incumbent_slot.remove(peer);
        self.had_usable_peers.remove(peer);
        self.by_peer.remove(peer);
    }

    /// Drop every slot whose handshake belongs to one of `dead` peer disco keys, cleaning the
    /// `(addr, VNI)` reverse attributions and incumbent hysteresis slot-by-slot (`Dual 2B-3`).
    /// Used when a disco key is detached (transferred to another peer) or revoked, so a dead
    /// key's relay slots never outlive the key under a still-live owning peer.
    pub(crate) fn remove_slots_with_peer_disco(
        &mut self,
        dead: &std::collections::HashSet<DiscoPublicKey>,
    ) {
        if dead.is_empty() {
            return;
        }
        let mut evicted: Vec<RelaySlotKey> = Vec::new();
        for slots in self.by_peer.values() {
            for slot in slots {
                if dead.contains(&slot.peer_disco) {
                    evicted.push(slot.slot_key());
                }
            }
        }
        self.drop_slot_keys(&evicted);
    }

    /// Slot-level pruning for `retain_peers_with_inactive`: drop every slot whose handshake
    /// belongs to a disco key outside `keep` (live active + retained inactive keys), even when
    /// the slot's owning peer is still live, keeping `by_addr_vni` and `incumbent_slot` in
    /// lockstep (`Dual 2B-3`).
    pub(crate) fn retain_peer_disco_slots(
        &mut self,
        keep: &std::collections::HashSet<DiscoPublicKey>,
    ) {
        let mut evicted: Vec<RelaySlotKey> = Vec::new();
        for slots in self.by_peer.values() {
            for slot in slots {
                if !keep.contains(&slot.peer_disco) {
                    evicted.push(slot.slot_key());
                }
            }
        }
        self.drop_slot_keys(&evicted);
    }

    /// Remove one exact relay slot, clearing its reverse attributions and incumbent state.
    pub(crate) fn remove_slot(
        &mut self,
        peer: &DiscoPublicKey,
        server_disco: &DiscoPublicKey,
        vni: u32,
    ) {
        self.drop_slot_keys(&[(*server_disco, vni)]);
        let _ = peer;
    }

    /// Shared removal path for slot-level pruning: clear `by_addr_vni` attributions and incumbent
    /// hysteresis for each `(server_disco, vni)` (unique per slot across peers by construction),
    /// then drop the matching slots and any peer left without one.
    fn drop_slot_keys(&mut self, keys: &[RelaySlotKey]) {
        if keys.is_empty() {
            return;
        }
        let dead: std::collections::HashSet<RelaySlotKey> = keys.iter().copied().collect();
        for &(srv, vni) in keys {
            let peer = self.by_peer.iter().find_map(|(peer, slots)| {
                slots
                    .iter()
                    .any(|s| s.slot_key() == (srv, vni))
                    .then_some(*peer)
            });
            if let Some(peer) = peer {
                self.forget_slot_addrs(&peer, &srv, vni);
                if self.incumbent_slot.get(&peer) == Some(&(srv, vni)) {
                    self.incumbent_slot.remove(&peer);
                }
            }
        }
        self.by_peer.retain(|_, slots| {
            slots.retain(|s| !dead.contains(&s.slot_key()));
            !slots.is_empty()
        });
    }

    /// Drop every peer-relay path and reverse address mapping (`[H-05]`).
    pub(crate) fn clear(&mut self) {
        self.by_peer.clear();
        self.by_addr_vni.clear();
        self.incumbent_slot.clear();
        self.had_usable_peers.clear();
    }

    /// Every peer key currently tracked in `by_peer`.
    pub(crate) fn peers(&self) -> Vec<DiscoPublicKey> {
        self.by_peer.keys().copied().collect()
    }

    /// Deduplicated set of relay server disco keys referenced by active slots in `by_peer`.
    pub(crate) fn active_server_disco_keys(&self) -> Vec<DiscoPublicKey> {
        let mut keys = Vec::new();
        for slots in self.by_peer.values() {
            for slot in slots {
                let k = slot.endpoint.server_disco;
                if !keys.contains(&k) {
                    keys.push(k);
                }
            }
        }
        keys
    }

    /// Every peer slot that currently wants a relayed ping, with
    /// `(peer, server_disco, addr, vni, is_confirmed)`.
    ///
    /// Once a 2-relay race produces a settled healthy winner (`>= 2` pongs and `!is_relay_degraded()`,
    /// including an incumbent retained via [`RELAY_SWITCH_HYSTERESIS_MS`]), every other confirmed
    /// slot for that peer that has already reported at least one pong stops refreshing so steady-state
    /// heartbeats are never doubled and the unused server VNI expires after its idle timeout.
    pub(crate) fn wanting_ping(
        &self,
        now: Instant,
        refresh_lead: Duration,
    ) -> Vec<(DiscoPublicKey, DiscoPublicKey, SocketAddr, u32, bool)> {
        let mut out = Vec::new();
        for (peer, slots) in &self.by_peer {
            let settled_win = self.settled_winner_slot(peer, now);
            for path in slots {
                if !path.wants_ping(now, refresh_lead) {
                    continue;
                }
                // Do not double-probe a dormant warm VNI that already has an active wake probe in
                // flight within its RTT-adaptive `warm_wake_grace` window.
                if path.active_warm_wake_remaining(now).is_some() {
                    continue;
                }
                if path.confirmed.is_some()
                    && let Some(win_key) = settled_win
                    && path.slot_key() != win_key
                    && path.quality.sample_count() >= 1
                {
                    continue;
                }
                let addr = path.confirmed.map(|c| c.addr).or(path.answered_addr);
                if let Some(addr) = addr {
                    out.push((
                        *peer,
                        path.endpoint.server_disco,
                        addr,
                        path.endpoint.vni,
                        // Keep "confirmed slot" for the caller's idle gating; a lapsed slot still
                        // has a confirmed record for that purpose even though its trust is stale.
                        path.confirmed.is_some(),
                    ));
                }
            }
        }
        out
    }

    /// Whether `peer` currently has a non-degraded warm VNI slot with an unanswered post-expiry
    /// wake probe still within its RTT-adaptive [`RelayPath::warm_wake_grace`].
    pub(crate) fn has_waking_warm_slot(&self, peer: &DiscoPublicKey, now: Instant) -> bool {
        self.by_peer.get(peer).is_some_and(|slots| {
            slots
                .iter()
                .any(|s| s.active_warm_wake_remaining(now).is_some())
        })
    }

    /// Remaining sub-second warm-wake deadlines across peers that have no live usable relay leg
    /// yet and are waiting for an in-flight warm VNI wake probe.
    pub(crate) fn waking_warm_waits(&self, now: Instant) -> Vec<(DiscoPublicKey, Duration)> {
        let mut out = Vec::new();
        for (peer, slots) in &self.by_peer {
            if self.best_usable(peer, now).is_some() {
                continue;
            }
            if let Some(wait) = slots
                .iter()
                .filter_map(|s| s.active_warm_wake_remaining(now))
                .min()
            {
                out.push((*peer, wait));
            }
        }
        out
    }

    /// Prune expired slots for `peer` and select dormant warm-standby or fresh `AnswerSent`
    /// unconfirmed slots eligible for an immediate 1-RTT wake-up probe.
    pub(crate) fn dormant_slots_for_wake(
        &mut self,
        peer: &DiscoPublicKey,
        now: Instant,
    ) -> (Vec<DormantWakeCandidate>, bool) {
        self.prune_stale_slots_for_peer(peer, now);
        let lapsed = self.take_lapsed_usable_for_peer(peer, now);
        if self
            .best_usable(peer, now)
            .and_then(|w| w.usable_quality(now))
            .is_some_and(|q| !q.is_relay_degraded())
        {
            return (Vec::new(), lapsed);
        }
        let Some(slots) = self.by_peer.get_mut(peer) else {
            return (Vec::new(), lapsed);
        };
        let mut due = Vec::new();
        for slot in slots {
            if slot.is_warm_standby(now)
                && !slot.quality.is_relay_degraded()
                && !slot.is_warm_refresh_stalled(now)
            {
                let Some(c) = slot.confirmed else {
                    continue;
                };
                // Always wake the winning confirmed relay address `c.addr` rather than an older
                // `answered_addr` that a faster rival may have superseded in `note_pong`.
                let target_addr = c.addr;
                let grace = slot.warm_wake_grace();
                let recent_attempt = slot.last_wake_attempt_at.is_some_and(|t| {
                    t >= c.trust_until && now.saturating_duration_since(t) < grace
                });
                let already_probing = recent_attempt
                    || slot.in_flight.values().any(|&(to, sent)| {
                        slot.matches_confirmed_target(&c, to)
                            && sent >= c.trust_until
                            && now.saturating_duration_since(sent) < grace
                    });
                if !already_probing {
                    slot.last_wake_attempt_at = Some(now);
                    due.push(DormantWakeCandidate {
                        server_disco: slot.endpoint.server_disco,
                        addr: target_addr,
                        vni: slot.endpoint.vni,
                        cached_answer: None,
                    });
                }
            } else if slot.confirmed.is_none()
                && slot.state == HandshakeState::AnswerSent
                && slot.age(now) < RELAY_PING_TIMEOUT
                && !slot.last_probe_timed_out
                && let Some(addr) = slot.answered_addr
            {
                let live_in_flight = slot
                    .in_flight
                    .values()
                    .filter(|&&(_, sent)| now.saturating_duration_since(sent) < RELAY_PING_TIMEOUT)
                    .count();
                if live_in_flight >= MAX_RELAY_PINGS_IN_FLIGHT {
                    continue;
                }
                let recent_attempt = slot.last_wake_attempt_at.is_some_and(|t| {
                    now.saturating_duration_since(t) < ANSWERSENT_WAKE_RETRY_INTERVAL
                });
                let already_probing = recent_attempt
                    || slot.in_flight.values().any(|&(to, sent)| {
                        to == addr
                            && now.saturating_duration_since(sent) < ANSWERSENT_WAKE_RETRY_INTERVAL
                    });
                if !already_probing {
                    slot.last_wake_attempt_at = Some(now);
                    due.push(DormantWakeCandidate {
                        server_disco: slot.endpoint.server_disco,
                        addr,
                        vni: slot.endpoint.vni,
                        cached_answer: slot.unconfirmed_bind_answer().map(<[u8]>::to_vec),
                    });
                }
            }
        }
        (due, lapsed)
    }

    /// Remove `(addr, vni)` attributions belonging to one specific `(peer, server_disco, slot_vni)` slot.
    fn forget_slot_addrs(
        &mut self,
        peer: &DiscoPublicKey,
        server_disco: &DiscoPublicKey,
        slot_vni: u32,
    ) {
        self.by_addr_vni
            .retain(|&(_, vni), (owner_peer, owner_srv)| {
                !(owner_peer == peer && owner_srv == server_disco && vni == slot_vni)
            });
    }

    /// Remove every `(addr, vni)` attribution belonging to `peer`.
    fn forget_addrs(&mut self, peer: &DiscoPublicKey) {
        self.by_addr_vni
            .retain(|_, (owner_peer, _)| owner_peer != peer);
    }
}

/// Strength ordering tuple for `RelayPath` slots: larger tuple = stronger slot
/// (`is_best` > `is_usable` > lower 2-hop score > higher `server_disco`, matching [`RelayPaths::best_usable`]).
fn slot_strength_key(
    slot: &RelayPath,
    best_key: Option<RelaySlotKey>,
    now: Instant,
) -> (bool, bool, core::cmp::Reverse<u64>, DiscoPublicKey) {
    let is_best = Some(slot.slot_key()) == best_key;
    let is_usable = slot.usable(now).is_some();
    let score = slot.two_hop_score_ms(now).unwrap_or(u64::MAX);
    (
        is_best,
        is_usable,
        core::cmp::Reverse(score),
        slot.endpoint.server_disco,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> DiscoPublicKey {
        DiscoPublicKey::from([b; 32])
    }

    fn endpoint(lamport_id: u64, vni: u32, addr: &str) -> RelayServerEndpoint {
        RelayServerEndpoint {
            server_disco: key(9),
            client_disco: [key(1), key(2)],
            lamport_id,
            vni,
            bind_lifetime: Duration::from_secs(30),
            steady_state_lifetime: Duration::from_secs(300),
            addr_ports: vec![addr.parse().unwrap()],
        }
    }

    #[test]
    fn pair_check_accepts_either_slot_order_and_rejects_a_third_party() {
        let ep = endpoint(1, 7, "192.0.2.10:41641");
        assert!(ep.is_for_pair(&key(1), &key(2)));
        assert!(ep.is_for_pair(&key(2), &key(1)));
        assert!(
            !ep.is_for_pair(&key(1), &key(3)),
            "an endpoint allocated for someone else must be refused"
        );
    }

    #[test]
    fn a_newer_lamport_id_supersedes_and_an_older_one_is_ignored() {
        let mut paths = RelayPaths::default();
        assert!(paths.insert(key(2), endpoint(5, 7, "192.0.2.10:41641"), 1));
        assert!(
            !paths.insert(key(2), endpoint(5, 8, "192.0.2.11:41641"), 2),
            "an equal Lamport id does not supersede"
        );
        assert!(
            !paths.insert(key(2), endpoint(4, 9, "192.0.2.12:41641"), 3),
            "an older Lamport id does not supersede"
        );
        assert_eq!(paths.get(&key(2)).unwrap().endpoint.vni, 7);
        assert!(paths.insert(key(2), endpoint(6, 11, "192.0.2.13:41641"), 4));
        assert_eq!(paths.get(&key(2)).unwrap().endpoint.vni, 11);
    }

    #[test]
    fn a_pong_confirms_the_relay_address_and_trust_expires() {
        let now = Instant::now();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        assert_eq!(path.usable(now), None);

        assert!(path.note_ping_sent([1u8; 12], relay, now));
        assert!(
            path.note_pong([1u8; 12], now + Duration::from_millis(20))
                .is_some()
        );
        assert_eq!(
            path.usable(now + Duration::from_millis(20)),
            Some((relay, 7))
        );
        assert_eq!(
            path.usable(now + TRUST_DURATION + Duration::from_secs(1)),
            None,
            "an unrefreshed relay path must lapse back to DERP"
        );
    }

    #[test]
    fn a_faster_rival_takes_over_and_a_slower_one_does_not_refresh_the_incumbent() {
        let now = Instant::now();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        let a: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        let b: SocketAddr = "192.0.2.11:41641".parse().unwrap();

        // `a` confirms with a 100ms round trip.
        assert!(path.note_ping_sent([1u8; 12], a, now));
        path.note_pong([1u8; 12], now + Duration::from_millis(100));
        assert_eq!(path.usable(now + Duration::from_millis(100)), Some((a, 7)));

        // A slower rival neither takes over nor extends `a`'s trust window.
        let held = now + Duration::from_millis(100) + TRUST_DURATION;
        assert!(path.note_ping_sent([2u8; 12], b, now));
        assert_eq!(
            path.note_pong([2u8; 12], now + Duration::from_millis(300)),
            Some((b, Duration::from_millis(300))),
            "a losing pong still reports the address it answered for, so the caller can tell it \
             apart from the confirmed one"
        );
        assert_eq!(path.usable(now + Duration::from_millis(300)), Some((a, 7)));
        assert_eq!(
            path.usable(held + Duration::from_millis(1)),
            None,
            "a rival pong must not keep the incumbent alive past its own trust"
        );

        // A faster rival does take over.
        let later = held + Duration::from_secs(1);
        assert!(path.note_ping_sent([3u8; 12], a, later));
        path.note_pong([3u8; 12], later + Duration::from_millis(100));
        assert!(path.note_ping_sent([4u8; 12], b, later));
        assert_eq!(
            path.note_pong([4u8; 12], later + Duration::from_millis(10)),
            Some((b, Duration::from_millis(10)))
        );
        assert_eq!(path.usable(later + Duration::from_millis(10)), Some((b, 7)));
    }

    #[test]
    fn post_v093_expired_confirmed_addr_does_not_block_rival_or_new_target() {
        let now = Instant::now();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        let a: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        let b: SocketAddr = "192.0.2.11:41641".parse().unwrap();
        assert!(path.note_ping_sent([1u8; 12], a, now));
        assert!(
            path.note_pong([1u8; 12], now + Duration::from_millis(100))
                .is_some()
        );
        let expired = now + Duration::from_millis(100) + TRUST_DURATION + Duration::from_millis(1);
        assert_eq!(path.usable(expired), None);
        assert!(path.wants_ping(expired, Duration::from_secs(1)));

        // An expired incumbent must not suppress a slower rival pong: once `a`'s trust lapsed,
        // `b` is the only live answer and must be confirmed.
        assert!(path.note_ping_sent([2u8; 12], b, expired));
        assert!(
            path.note_pong([2u8; 12], expired + Duration::from_millis(300))
                .is_some()
        );
        assert_eq!(
            path.usable(expired + Duration::from_millis(300)),
            Some((b, 7))
        );

        // `wanting_ping` must always wake a lapsed confirmed winning address `c.addr` rather than
        // falling back to an older pre-rival `answered_addr`, while unconfirmed `AnswerSent` slots
        // probe `answered_addr`.
        let mut paths = RelayPaths::default();
        let peer = key(2);
        let t0 = now + TRUST_DURATION + Duration::from_secs(10);
        assert!(paths.insert_at(peer, endpoint(1, 7, "192.0.2.10:41641"), 1, t0));
        {
            let slot = paths.get_by_vni_mut(&peer, 7).unwrap();
            slot.confirmed = Some(ConfirmedRelay {
                addr: a,
                latency: Duration::from_millis(100),
                confirmed_at: now,
                trust_until: t0 - Duration::from_secs(1),
                gso_disabled: false,
            });
            slot.answered_addr = Some(b);
        }
        let wake: Vec<_> = paths
            .wanting_ping(t0, Duration::from_secs(1))
            .into_iter()
            .filter(|(p, _, _, _, _)| *p == peer)
            .collect();
        assert!(
            wake.iter().any(|(_, _, addr, _, is_conf)| *addr == a && *is_conf),
            "wanting_ping must target confirmed winning c.addr over stale answered_addr: {wake:?}"
        );
        {
            let slot = paths.get_by_vni_mut(&peer, 7).unwrap();
            slot.confirmed = None;
            slot.note_answered(b);
        }
        let wake: Vec<_> = paths
            .wanting_ping(t0, Duration::from_secs(1))
            .into_iter()
            .filter(|(p, _, _, _, _)| *p == peer)
            .collect();
        assert!(
            wake.iter().any(|(_, _, addr, _, is_conf)| *addr == b && !*is_conf),
            "unconfirmed AnswerSent slot must target answered_addr: {wake:?}"
        );
    }

    #[test]
    fn an_unsolicited_pong_confirms_nothing() {
        let now = Instant::now();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        assert!(path.note_pong([9u8; 12], now).is_none());
        assert_eq!(path.usable(now), None);
    }

    #[test]
    fn a_transaction_id_is_single_use() {
        let now = Instant::now();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        assert!(path.note_ping_sent([3u8; 12], relay, now));
        assert!(path.note_pong([3u8; 12], now).is_some());
        assert!(
            path.note_pong([3u8; 12], now).is_none(),
            "a replayed pong must not re-confirm"
        );
    }

    #[test]
    fn in_flight_pings_are_capped_and_pruned() {
        let now = Instant::now();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        for i in 0..MAX_RELAY_PINGS_IN_FLIGHT {
            assert!(path.note_ping_sent([i as u8; 12], relay, now));
        }
        assert!(
            !path.note_ping_sent([200u8; 12], relay, now),
            "the cap must refuse the next ping"
        );
        // Once the outstanding ones time out they are pruned and room reappears.
        let later = now + RELAY_PING_TIMEOUT + Duration::from_secs(1);
        assert!(path.note_ping_sent([201u8; 12], relay, later));
    }

    #[test]
    fn attribution_follows_the_peer_and_is_dropped_with_it() {
        let mut paths = RelayPaths::default();
        let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        paths.insert(key(2), endpoint(1, 7, "192.0.2.10:41641"), 1);
        paths.set_confirmed_addrs(key(2), key(9), [relay], 7);
        assert_eq!(paths.peer_for_addr(relay, 7), Some(key(2)));
        assert_eq!(
            paths.peer_for_addr(relay, 8),
            None,
            "the VNI is part of the key"
        );
        paths.remove(&key(2));
        assert_eq!(paths.peer_for_addr(relay, 7), None);
    }

    #[test]
    fn attribution_is_replaced_not_accumulated() {
        let mut paths = RelayPaths::default();
        let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        paths.insert(key(2), endpoint(1, 7, "192.0.2.10:41641"), 1);

        // A relay that answers from a fresh source port on every refresh pong. Without
        // replacement each round would leave another entry behind for this one peer.
        for port in 50_000u16..50_064 {
            let observed: SocketAddr = format!("192.0.2.10:{port}").parse().unwrap();
            paths.set_confirmed_addrs(key(2), key(9), [relay, observed], 7);
            assert_eq!(paths.peer_for_addr(observed, 7), Some(key(2)));
        }

        assert_eq!(
            paths.by_addr_vni.len(),
            2,
            "the map must hold only the addresses in use, not one per pong ever seen"
        );
        assert_eq!(paths.peer_for_addr(relay, 7), Some(key(2)));
        assert_eq!(
            paths.peer_for_addr("192.0.2.10:50000".parse().unwrap(), 7),
            None,
            "a source port the relay has stopped using must stop attributing"
        );
    }

    #[test]
    fn replacing_attribution_leaves_another_peers_entries_alone() {
        let mut paths = RelayPaths::default();
        let a: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        let b: SocketAddr = "192.0.2.11:41641".parse().unwrap();
        paths.insert(key(2), endpoint(1, 7, "192.0.2.10:41641"), 1);
        paths.insert(key(3), endpoint(1, 8, "192.0.2.11:41641"), 1);
        paths.set_confirmed_addrs(key(2), key(9), [a], 7);
        paths.set_confirmed_addrs(key(3), key(9), [b], 8);

        paths.set_confirmed_addrs(key(2), key(9), [a], 7);
        assert_eq!(paths.peer_for_addr(b, 8), Some(key(3)));
    }

    #[test]
    fn a_challenge_is_matched_by_server_key_and_vni() {
        let mut paths = RelayPaths::default();
        paths.insert(key(2), endpoint(1, 7, "192.0.2.10:41641"), 1);
        assert_eq!(paths.peer_for_server(&key(9), 7), Some(key(2)));
        assert_eq!(paths.peer_for_server(&key(9), 8), None);
        assert_eq!(paths.peer_for_server(&key(8), 7), None);
    }

    #[test]
    fn dual_relay_slots_race_end_to_end_apply_hysteresis_and_quiet_losing_slot() {
        let t0 = Instant::now();
        let peer = key(2);
        let addr_slow: SocketAddr = "192.0.2.10:40000".parse().unwrap();
        let addr_fast: SocketAddr = "192.0.2.20:40000".parse().unwrap();
        let mut ep_slow = endpoint(100, 10, "192.0.2.10:40000");
        ep_slow.server_disco = key(3);
        let mut ep_fast = endpoint(1, 20, "192.0.2.20:40000");
        ep_fast.server_disco = key(9);

        let mut paths = RelayPaths::default();
        assert!(paths.insert_at(peer, ep_slow, 1, t0));
        assert!(paths.insert_at(peer, ep_fast, 2, t0 + Duration::from_millis(50)));
        assert_eq!(
            paths.slots(&peer).len(),
            2,
            "both relay servers must coexist during 2-hop race"
        );

        // Slow relay confirms first at 190ms; fast relay confirms 20ms later at 72ms.
        {
            let p_slow = paths.get_by_vni_mut(&peer, 10).unwrap();
            assert!(p_slow.note_ping_sent([1u8; 12], addr_slow, t0));
            assert!(
                p_slow
                    .note_pong([1u8; 12], t0 + Duration::from_millis(190))
                    .is_some()
            );
        }
        paths.set_confirmed_addrs(peer, key(3), [addr_slow], 10);
        assert_eq!(
            paths
                .select_best_usable(&peer, t0 + Duration::from_millis(190))
                .unwrap()
                .endpoint
                .vni,
            10
        );

        {
            let p_fast = paths.get_by_vni_mut(&peer, 20).unwrap();
            assert!(p_fast.note_ping_sent([2u8; 12], addr_fast, t0 + Duration::from_millis(50)));
            assert!(
                p_fast
                    .note_pong([2u8; 12], t0 + Duration::from_millis(122))
                    .is_some()
            );
        }
        paths.set_confirmed_addrs(peer, key(9), [addr_fast], 20);

        // Both VNIs remain independently attributed for inbound WireGuard during handoff!
        assert_eq!(paths.peer_for_addr(addr_slow, 10), Some(peer));
        assert_eq!(paths.peer_for_addr(addr_fast, 20), Some(peer));

        // Fast 72ms 2-hop relay beats 190ms incumbent by >12ms hysteresis and takes over.
        let t_race = t0 + Duration::from_millis(200);
        assert_eq!(
            paths
                .select_best_usable(&peer, t_race)
                .unwrap()
                .endpoint
                .vni,
            20
        );

        // Deliver a 2nd pong on the fast winner (`sample_count >= 2`): refresh scheduler must now
        // keep pinging ONLY the winning VNI 20 and stop refreshing losing VNI 10.
        {
            let p_fast = paths.get_by_vni_mut(&peer, 20).unwrap();
            assert!(p_fast.note_ping_sent([3u8; 12], addr_fast, t0 + Duration::from_millis(500)));
            assert!(
                p_fast
                    .note_pong([3u8; 12], t0 + Duration::from_millis(570))
                    .is_some()
            );
        }
        let t_refresh = t0 + TRUST_DURATION - Duration::from_millis(500);
        let due = paths.wanting_ping(t_refresh, Duration::from_secs(2));
        let due_vnis: Vec<u32> = due.iter().map(|(_, _, _, vni, _)| *vni).collect();
        assert_eq!(
            due_vnis,
            vec![20],
            "settled 2-hop winner must quiet the losing relay slot so unused VNI expires cleanly"
        );

        // When a 3rd relay server arrives later, it evicts the weaker losing slot (VNI 10) while
        // keeping the winning slot (VNI 20) untouched.
        let mut ep_third = endpoint(1, 30, "192.0.2.30:40000");
        ep_third.server_disco = key(5);
        assert!(paths.insert_at(peer, ep_third, 3, t_refresh));
        assert!(paths.get_by_vni(&peer, 20).is_some());
        assert!(paths.get_by_vni(&peer, 30).is_some());
        assert!(paths.get_by_vni(&peer, 10).is_none());
        assert_eq!(paths.peer_for_addr(addr_slow, 10), None);
        assert_eq!(paths.peer_for_addr(addr_fast, 20), Some(peer));
    }

    #[test]
    fn hysteresis_retained_incumbent_quiets_challenger_keeps_300s_warm_standby_and_wakes_on_degrade()
     {
        let t0 = Instant::now();
        let peer = key(2);
        let addr_inc: SocketAddr = "192.0.2.10:40000".parse().unwrap();
        let addr_chal: SocketAddr = "192.0.2.20:40000".parse().unwrap();
        let mut ep_inc = endpoint(1, 10, "192.0.2.10:40000");
        ep_inc.server_disco = key(4);
        let mut ep_chal = endpoint(1, 20, "192.0.2.20:40000");
        ep_chal.server_disco = key(8);

        let mut paths = RelayPaths::default();
        assert!(paths.insert_at(peer, ep_inc, 1, t0));
        assert!(paths.insert_at(peer, ep_chal, 2, t0));

        // Incumbent settles with 2 pongs at 80ms (`incumbent_vni = 10`).
        for (tx, send_off) in [([1u8; 12], 0u64), ([2u8; 12], 200u64)] {
            let p = paths.get_by_vni_mut(&peer, 10).unwrap();
            let sent = t0 + Duration::from_millis(send_off);
            assert!(p.note_ping_sent(tx, addr_inc, sent));
            assert!(p.note_pong(tx, sent + Duration::from_millis(80)).is_some());
        }
        paths.set_confirmed_addrs(peer, key(4), [addr_inc], 10);
        assert_eq!(
            paths
                .select_best_usable(&peer, t0 + Duration::from_millis(300))
                .unwrap()
                .endpoint
                .vni,
            10
        );

        // Challenger reports 74ms (6ms faster, strictly within 12ms hysteresis): incumbent VNI 10
        // must remain winner, AND challenger VNI 20 must still quiet its refresh heartbeat!
        {
            let p = paths.get_by_vni_mut(&peer, 20).unwrap();
            let sent = t0 + Duration::from_millis(220);
            assert!(p.note_ping_sent([3u8; 12], addr_chal, sent));
            assert!(
                p.note_pong(tx_id_3(), sent + Duration::from_millis(74))
                    .is_some()
            );
        }
        paths.set_confirmed_addrs(peer, key(8), [addr_chal], 20);
        assert_eq!(
            paths
                .select_best_usable(&peer, t0 + Duration::from_millis(350))
                .unwrap()
                .endpoint
                .vni,
            10
        );

        let t_due = t0 + Duration::from_millis(280) + TRUST_DURATION - Duration::from_secs(1);
        let due_vnis: Vec<u32> = paths
            .wanting_ping(t_due, Duration::from_secs(2))
            .into_iter()
            .map(|(_, _, _, vni, _)| vni)
            .collect();
        assert_eq!(
            due_vnis,
            vec![10],
            "challenger inside the 12ms hysteresis band must also stop refreshing once incumbent is settled"
        );

        // Keep incumbent refreshed past challenger's 6.5s trust expiry (+15s < 300s steady-state):
        // challenger VNI 20 must remain dormant in `slots` (zero refresh pings while VNI 10 is
        // healthy, and NOT marked degraded).
        {
            let p = paths.get_by_vni_mut(&peer, 10).unwrap();
            assert!(p.note_ping_sent([4u8; 12], addr_inc, t_due));
            assert!(
                p.note_pong([4u8; 12], t_due + Duration::from_millis(80))
                    .is_some()
            );
        }
        let t_dormant = t_due + Duration::from_secs(5);
        paths.prune_stale_slots(t_dormant);
        assert!(paths.get_by_vni(&peer, 10).is_some());
        assert!(
            paths.get_by_vni(&peer, 20).is_some(),
            "quieted runner-up must stay retained as a dormant warm standby within 300s steady-state lifetime"
        );
        assert_eq!(
            paths
                .wanting_ping(t_dormant, Duration::from_secs(2))
                .into_iter()
                .map(|(_, _, _, vni, _)| vni)
                .collect::<Vec<_>>(),
            vec![10],
            "dormant runner-up must emit zero pings while settled winner remains healthy"
        );
        let (healthy, degraded) = paths.server_health_for_peer(&peer, t_dormant);
        assert_eq!(healthy, vec![key(4), key(8)]);
        assert!(
            degraded.is_empty(),
            "dormant runner-up server must be tracked as warm standby and not blacklisted as degraded"
        );

        // Now incumbent VNI 10 suddenly degrades (380ms RTT spikes pushing EWMA >= 320ms):
        // `wanting_ping` must immediately wake dormant runner-up VNI 20 so it re-confirms in 1 RTT!
        {
            let p = paths.get_by_vni_mut(&peer, 10).unwrap();
            for seq in 0..8u8 {
                let tx = [40 + seq; 12];
                assert!(p.note_ping_sent(tx, addr_inc, t_dormant));
                assert!(
                    p.note_pong(tx, t_dormant + Duration::from_millis(390))
                        .is_some()
                );
            }
        }
        let t_degraded = t_dormant + Duration::from_millis(400);
        let woke_vnis: Vec<u32> = paths
            .wanting_ping(t_degraded, Duration::from_secs(2))
            .into_iter()
            .map(|(_, _, _, vni, _)| vni)
            .collect();
        assert!(
            woke_vnis.contains(&20),
            "degraded incumbent must immediately wake the dormant 300s runner-up VNI: got {woke_vnis:?}"
        );
        {
            let p_chal = paths.get_by_vni_mut(&peer, 20).unwrap();
            assert!(p_chal.note_ping_sent([99u8; 12], addr_chal, t_degraded));
            assert!(
                p_chal
                    .note_pong([99u8; 12], t_degraded + Duration::from_millis(75))
                    .is_some()
            );
        }
        assert_eq!(
            paths
                .select_best_usable(&peer, t_degraded + Duration::from_millis(80))
                .unwrap()
                .endpoint
                .vni,
            20,
            "woken runner-up must take over in 1 UDP RTT"
        );

        // Once both slots sit idle past `steady_state_lifetime` (300s), pruning reclaims them and
        // clears `by_addr_vni`.
        let t_expired = t_degraded + TRUST_DURATION + Duration::from_secs(301);
        paths.prune_stale_slots(t_expired);
        assert!(paths.slots(&peer).is_empty());
        assert_eq!(paths.peer_for_addr(addr_inc, 10), None);
        assert_eq!(paths.peer_for_addr(addr_chal, 20), None);
    }

    fn tx_id_3() -> TxId {
        [3u8; 12]
    }

    #[test]
    fn equal_score_tiebreak_prefers_higher_server_disco_consistently_in_selection_and_eviction() {
        let t0 = Instant::now();
        let peer = key(2);
        let mut ep_lo = endpoint(1, 10, "192.0.2.10:40000");
        ep_lo.server_disco = key(3);
        let mut ep_hi = endpoint(1, 20, "192.0.2.20:40000");
        ep_hi.server_disco = key(9);
        let mut ep_mid = endpoint(1, 30, "192.0.2.30:40000");
        ep_mid.server_disco = key(6);

        let mut paths = RelayPaths::default();
        assert!(paths.insert_at(peer, ep_lo, 1, t0));
        assert!(paths.insert_at(peer, ep_hi, 2, t0));
        for (vni, addr, tx) in [
            (
                10u32,
                "192.0.2.10:40000".parse::<SocketAddr>().unwrap(),
                [1u8; 12],
            ),
            (
                20u32,
                "192.0.2.20:40000".parse::<SocketAddr>().unwrap(),
                [2u8; 12],
            ),
        ] {
            let p = paths.get_by_vni_mut(&peer, vni).unwrap();
            assert!(p.note_ping_sent(tx, addr, t0));
            assert!(p.note_pong(tx, t0 + Duration::from_millis(100)).is_some());
        }
        assert_eq!(
            paths
                .best_usable(&peer, t0 + Duration::from_millis(100))
                .unwrap()
                .endpoint
                .server_disco,
            key(9)
        );
        // Inserting a 3rd server must evict `key(3)` (smaller `server_disco`) and keep `key(9)`.
        assert!(paths.insert_at(peer, ep_mid, 3, t0 + Duration::from_millis(100)));
        assert!(paths.get_by_vni(&peer, 20).is_some());
        assert!(paths.get_by_vni(&peer, 30).is_some());
        assert!(paths.get_by_vni(&peer, 10).is_none());
    }

    #[test]
    fn colliding_vni_across_two_relay_servers_and_stalled_refresh_classification_and_wire_clamping()
    {
        let t0 = Instant::now();
        let peer = key(2);
        let addr_a: SocketAddr = "192.0.2.10:40000".parse().unwrap();
        let addr_b: SocketAddr = "192.0.2.20:40000".parse().unwrap();
        // Both Server A (`key(4)`) and Server B (`key(8)`) allocate the SAME VNI `77`!
        let mut ep_a = endpoint(1, 77, "192.0.2.10:40000");
        ep_a.server_disco = key(4);
        let mut ep_b = endpoint(1, 77, "192.0.2.20:40000");
        ep_b.server_disco = key(8);

        let mut paths = RelayPaths::default();
        assert!(paths.insert_at(peer, ep_a, 1, t0));
        assert!(paths.insert_at(peer, ep_b, 2, t0));
        assert_eq!(paths.slots(&peer).len(), 2);

        // Confirm Server A (`key(4)`) on VNI 77, while Server B (`key(8)`) stays unconfirmed past `bind_lifetime` (30s).
        {
            let pa = paths.get_slot_mut(&peer, &key(4), 77).unwrap();
            assert!(pa.note_ping_sent([1u8; 12], addr_a, t0));
            assert!(
                pa.note_pong([1u8; 12], t0 + Duration::from_millis(50))
                    .is_some()
            );
        }
        paths.set_confirmed_addrs(peer, key(4), [addr_a], 77);
        paths.set_confirmed_addrs(peer, key(8), [addr_b], 77);
        assert_eq!(paths.peer_for_addr(addr_a, 77), Some(peer));
        assert_eq!(paths.peer_for_addr(addr_b, 77), Some(peer));

        // Keep Server A refreshed at t = 29s while Server B's 30s unconfirmed `bind_lifetime` expires at t = 31s.
        let t_refresh = t0 + Duration::from_secs(29);
        {
            let pa = paths.get_slot_mut(&peer, &key(4), 77).unwrap();
            assert!(pa.note_ping_sent([2u8; 12], addr_a, t_refresh));
            assert!(
                pa.note_pong([2u8; 12], t_refresh + Duration::from_millis(50))
                    .is_some()
            );
        }
        let t_prune = t0 + Duration::from_secs(31);
        paths.prune_stale_slots(t_prune);
        assert!(
            paths.get_slot(&peer, &key(4), 77).is_some(),
            "pruning colliding-VNI expired slot on Server B must NOT delete healthy slot on Server A"
        );
        assert!(paths.get_slot(&peer, &key(8), 77).is_none());
        assert_eq!(
            paths.peer_for_addr(addr_a, 77),
            Some(peer),
            "Server A's inbound address attribution must survive Server B's colliding-VNI eviction"
        );
        assert_eq!(paths.peer_for_addr(addr_b, 77), None);

        // Next, simulate Server A actually stalling: a refresh ping is sent before `trust_until`
        // (`t_refresh + 3.5s`), receives NO pong, and `trust_until` lapses at `t_refresh + 7s`.
        {
            let pa = paths.get_slot_mut(&peer, &key(4), 77).unwrap();
            assert!(pa.note_ping_sent([3u8; 12], addr_a, t_refresh + Duration::from_millis(3500)));
        }
        let (healthy, degraded) =
            paths.server_health_for_peer(&peer, t_refresh + Duration::from_secs(7));
        assert!(healthy.is_empty());
        assert_eq!(
            degraded,
            vec![key(4)],
            "confirmed slot whose pre-expiry refresh ping went unanswered must be marked degraded immediately"
        );

        // Also verify `RelayServerEndpoint::from_wire` clamps huge peer-supplied wire lifetimes.
        let sender_sk = ts_keys::DiscoPrivateKey::random();
        let recv_sk = ts_keys::DiscoPrivateKey::random();
        let huge_ep = RelayServerEndpoint {
            server_disco: key(9),
            client_disco: [sender_sk.public_key(), recv_sk.public_key()],
            lamport_id: 1,
            vni: 99,
            bind_lifetime: Duration::from_nanos(u64::MAX),
            steady_state_lifetime: Duration::from_nanos(u64::MAX),
            addr_ports: vec![addr_a],
        };
        let mut sealed =
            crate::disco::seal_call_me_maybe_via(&sender_sk, &recv_sk.public_key(), &huge_ep)
                .unwrap();
        let crate::disco::Inbound::CallMeMaybeVia {
            endpoint: clamped, ..
        } = crate::disco::open(&recv_sk, &mut sealed).unwrap()
        else {
            panic!("expected CallMeMaybeVia");
        };
        assert_eq!(clamped.bind_lifetime, MAX_RELAY_BIND_LIFETIME);
        assert_eq!(
            clamped.steady_state_lifetime,
            MAX_RELAY_STEADY_STATE_LIFETIME
        );
    }

    #[test]
    fn h2_cross_peer_vni_collision_confirmed_addr_hijack_stalled_timeout_and_rebind_clear() {
        let t0 = Instant::now();
        let peer_a = key(2);
        let peer_b = key(3);
        let srv_1 = key(9);
        let srv_2 = key(8);
        let honest_addr: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        let evil_addr: SocketAddr = "198.51.100.20:41641".parse().unwrap();

        let mut paths = RelayPaths::default();
        let ep_a = RelayServerEndpoint {
            server_disco: srv_1,
            client_disco: [key(1), peer_a],
            lamport_id: 1,
            vni: 555,
            bind_lifetime: Duration::from_secs(30),
            steady_state_lifetime: Duration::from_secs(300),
            addr_ports: vec![honest_addr],
        };
        assert!(paths.insert_at(peer_a, ep_a, 1, t0));

        // 1. P2-2 / H-2a: Distinct peer_b claiming the SAME `(srv_1, vni = 555)` MUST be rejected!
        let ep_b_collide_srv = RelayServerEndpoint {
            server_disco: srv_1,
            client_disco: [key(1), peer_b],
            lamport_id: 99,
            vni: 555,
            bind_lifetime: Duration::from_secs(30),
            steady_state_lifetime: Duration::from_secs(300),
            addr_ports: vec![evil_addr],
        };
        assert!(
            !paths.insert_at(peer_b, ep_b_collide_srv, 2, t0),
            "cross-peer duplicate (server_disco, vni) must be rejected while peer_a's slot is live"
        );

        // 2. Review 2 #3 / H-2b: peer_b uses a DIFFERENT `server_disco = srv_2` with the same
        // `vni = 555`, then attempts to overwrite `(honest_addr, 555)` in `set_confirmed_addrs`.
        let ep_b_other_srv = RelayServerEndpoint {
            server_disco: srv_2,
            client_disco: [key(1), peer_b],
            lamport_id: 1,
            vni: 555,
            bind_lifetime: Duration::from_secs(30),
            steady_state_lifetime: Duration::from_secs(300),
            addr_ports: vec![evil_addr],
        };
        assert!(paths.insert_at(peer_b, ep_b_other_srv, 3, t0));
        paths.set_confirmed_addrs(peer_a, srv_1, [honest_addr], 555);
        assert_eq!(paths.peer_for_addr(honest_addr, 555), Some(peer_a));

        // Evil peer tries to register `[evil_addr, honest_addr]` on `vni = 555`: `honest_addr` MUST
        // stay attributed to `peer_a`!
        paths.set_confirmed_addrs(peer_b, srv_2, [evil_addr, honest_addr], 555);
        assert_eq!(
            paths.peer_for_addr(honest_addr, 555),
            Some(peer_a),
            "another peer/server slot must never hijack an active (addr, vni) attribution"
        );
        assert_eq!(paths.peer_for_addr(evil_addr, 555), Some(peer_b));

        // 3. Review 2 #7: Confirm `peer_a`'s slot, let `trust_until` lapse, send a wake-up ping that
        // times out and gets pruned by a subsequent `note_ping_sent` to another address — slot must
        // still be reported in `degraded_or_stalled` via `last_probe_timed_out`.
        {
            let pa = paths.get_slot_mut(&peer_a, &srv_1, 555).unwrap();
            assert!(pa.note_ping_sent([1u8; 12], honest_addr, t0));
            assert!(
                pa.note_pong([1u8; 12], t0 + Duration::from_millis(20))
                    .is_some()
            );
            // Post-expiry wake-up ping at t0 + 7s...
            assert!(pa.note_ping_sent([2u8; 12], honest_addr, t0 + Duration::from_secs(7)));
            // Prune `[2u8; 12]` by sending to an alternate addr after `RELAY_PING_TIMEOUT` (t0 + 13s).
            assert!(pa.note_ping_sent([3u8; 12], evil_addr, t0 + Duration::from_secs(13)));
        }
        let (healthy, degraded) =
            paths.server_health_for_peer(&peer_a, t0 + Duration::from_secs(13));
        assert!(healthy.is_empty());
        assert_eq!(degraded, vec![srv_1]);

        // 4. P2-4: `clear_on_rebind` clears all bound slots and `(addr, vni)` attributions.
        paths.clear_on_rebind();
        assert!(paths.slots(&peer_a).is_empty());
        assert_eq!(paths.peer_for_addr(honest_addr, 555), None);
        assert_eq!(paths.peer_for_addr(evil_addr, 555), None);
    }

    #[test]
    fn post_7f7a06a_relay_paths_rejects_out_of_range_vni() {
        let mut paths = RelayPaths::default();
        let peer = key(7);
        let srv = key(8);
        let addr: SocketAddr = "198.51.100.5:41641".parse().unwrap();
        let ep_zero = RelayServerEndpoint {
            server_disco: srv,
            vni: 0,
            lamport_id: 1,
            addr_ports: vec![addr],
            client_disco: [key(1), peer],
            bind_lifetime: Duration::from_secs(30),
            steady_state_lifetime: Duration::from_secs(300),
        };
        let ep_big = RelayServerEndpoint {
            vni: 0x0100_0000,
            ..ep_zero.clone()
        };
        assert!(!paths.insert_at(peer, ep_zero, 1, Instant::now()));
        assert!(!paths.insert_at(peer, ep_big, 1, Instant::now()));
    }

    #[test]
    fn relay_path_gso_disabled_tracks_confirmed_addr_and_resets_on_addr_change() {
        let mut paths = RelayPaths::default();
        let t0 = Instant::now();
        let peer = key(21);
        let srv = key(22);
        let addr_a: SocketAddr = "198.51.100.10:40000".parse().unwrap();
        let addr_b: SocketAddr = "198.51.100.11:40000".parse().unwrap();
        let ep = RelayServerEndpoint {
            server_disco: srv,
            vni: 777,
            lamport_id: 1,
            addr_ports: vec![addr_a, addr_b],
            client_disco: [key(1), peer],
            bind_lifetime: Duration::from_secs(30),
            steady_state_lifetime: Duration::from_secs(300),
        };
        assert!(paths.insert_at(peer, ep, 1, t0));
        {
            let slot = paths.get_slot_mut(&peer, &srv, 777).unwrap();
            slot.note_answered(addr_a);
            assert!(slot.note_ping_sent([1u8; 12], addr_a, t0));
            assert!(
                slot.note_pong([1u8; 12], t0 + Duration::from_millis(30))
                    .is_some()
            );
        }
        assert!(!paths.is_relay_gso_disabled(&peer, 777, addr_a));

        // Disable GSO on addr_a and verify a periodic pong refresh on addr_a preserves the flag.
        paths.set_relay_gso_disabled(&peer, 777, addr_a, true);
        assert!(paths.is_relay_gso_disabled(&peer, 777, addr_a));
        {
            let slot = paths.get_slot_mut(&peer, &srv, 777).unwrap();
            assert!(slot.note_ping_sent([2u8; 12], addr_a, t0 + Duration::from_secs(1)));
            assert!(
                slot.note_pong(
                    [2u8; 12],
                    t0 + Duration::from_secs(1) + Duration::from_millis(25)
                )
                .is_some()
            );
        }
        assert!(
            paths.is_relay_gso_disabled(&peer, 777, addr_a),
            "same-address pong refresh must preserve gso_disabled"
        );

        // Switching to faster rival addr_b resets gso_disabled back to false.
        {
            let slot = paths.get_slot_mut(&peer, &srv, 777).unwrap();
            assert!(slot.note_ping_sent([3u8; 12], addr_b, t0 + Duration::from_secs(2)));
            assert!(
                slot.note_pong(
                    [3u8; 12],
                    t0 + Duration::from_secs(2) + Duration::from_millis(5)
                )
                .is_some()
            );
        }
        assert!(!paths.is_relay_gso_disabled(&peer, 777, addr_b));
    }
}
