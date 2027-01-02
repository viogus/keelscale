//! Background TX, pinger, STUN prober, advertiser, `CallMeMaybe`, and traffic-driven discovery
//! loops for [`super::DirectManager`].

use super::*;

/// Bridge outbound WireGuard packets from the dataplane directly to [`MagicSock`].
pub(super) async fn run_direct_tx(
    sock: Arc<MagicSock>,
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    peer_db_gen: Arc<AtomicU64>,
    mut from_dataplane: UnderlayFromDataplane,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    if *shutdown.borrow() {
        return;
    }
    const MAX_TX_COALESCE_PKTS: usize = 128;
    const TX_IDLE_TRIM_AFTER: std::time::Duration = ts_packet::pool::POOL_IDLE_TRIM;
    const SMOLTCP_IDLE_TRIM_TTL: std::time::Duration = std::time::Duration::from_secs(30);

    let mut lookup = CachedPeerToDisco::new(peer_db, peer_db_gen);
    let mut pending_tx: Option<(PeerId, Vec<ts_packet::PacketMut>)> = None;
    let mut fast_turns: u8 = 0;
    let mut idle_wait: Option<std::time::Duration> = None;
    let mut smoltcp_trim_due: Option<std::time::Instant> = None;

    loop {
        if *shutdown.borrow() {
            break;
        }
        let first_tx = if let Some(pending) = pending_tx.take() {
            fast_turns = fast_turns.saturating_add(1);
            if fast_turns >= 16 {
                fast_turns = 0;
                tokio::task::yield_now().await;
            }
            Some(pending)
        } else {
            match from_dataplane.try_recv() {
                Ok(first) => {
                    fast_turns = fast_turns.saturating_add(1);
                    if fast_turns >= 16 {
                        fast_turns = 0;
                        tokio::task::yield_now().await;
                    }
                    Some(first)
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                    tracing::warn!("direct underlay queue closed");
                    break;
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {
                    fast_turns = 0;
                    if let Some(wait) = idle_wait {
                        tokio::select! {
                            biased;
                            _ = shutdown.changed() => break,
                            res = tokio::time::timeout(wait, from_dataplane.recv()) => match res {
                                Ok(Some(first)) => Some(first),
                                Ok(None) => {
                                    tracing::warn!("direct underlay queue closed");
                                    break;
                                }
                                Err(_elapsed) => {
                                    idle_wait = ts_packet::pool::maybe_trim_idle();
                                    if let Some(due) = smoltcp_trim_due {
                                        let now = std::time::Instant::now();
                                        if now >= due {
                                            if let Some(rem) =
                                                ts_netstack_smoltcp::netcore::buf_pool::maybe_trim_idle(
                                                    SMOLTCP_IDLE_TRIM_TTL,
                                                )
                                            {
                                                smoltcp_trim_due = Some(now + rem);
                                                idle_wait =
                                                    Some(idle_wait.map_or(rem, |w| w.min(rem)));
                                            } else {
                                                smoltcp_trim_due = None;
                                            }
                                        } else {
                                            let rem = due.saturating_duration_since(now);
                                            idle_wait =
                                                Some(idle_wait.map_or(rem, |w| w.min(rem)));
                                        }
                                    }
                                    continue;
                                }
                            },
                        }
                    } else {
                        tokio::select! {
                            biased;
                            _ = shutdown.changed() => break,
                            res = from_dataplane.recv() => match res {
                                Some(first) => Some(first),
                                None => {
                                    tracing::warn!("direct underlay queue closed");
                                    break;
                                }
                            },
                        }
                    }
                }
            }
        };

        if let Some((peer, mut first_pkts)) = first_tx {
            let mut first = if first_pkts.len() > MAX_TX_COALESCE_PKTS {
                let tail = first_pkts.split_off(MAX_TX_COALESCE_PKTS);
                pending_tx = Some((peer, tail));
                (peer, first_pkts)
            } else {
                (peer, first_pkts)
            };
            let mut total_pkts = first.1.len();
            let mut extra_batches: Vec<(PeerId, Vec<ts_packet::PacketMut>)> = Vec::new();
            while total_pkts < MAX_TX_COALESCE_PKTS {
                let Ok((peer_id, mut pkts)) = from_dataplane.try_recv() else {
                    break;
                };
                let remaining = MAX_TX_COALESCE_PKTS - total_pkts;
                if pkts.len() > remaining {
                    let tail = pkts.split_off(remaining);
                    pending_tx = Some((peer_id, tail));
                }
                total_pkts += pkts.len();
                let last = extra_batches.last_mut().unwrap_or(&mut first);
                if last.0 == peer_id {
                    last.1.append(&mut pkts);
                    ts_packet::pool::recycle_packet_vec(pkts);
                } else if !pkts.is_empty() {
                    extra_batches.push((peer_id, pkts));
                } else {
                    ts_packet::pool::recycle_packet_vec(pkts);
                }
            }

            for (peer_id, pkts) in core::iter::once(first).chain(extra_batches) {
                if *shutdown.borrow() {
                    ts_packet::pool::recycle_packet_vec(pkts);
                    return;
                }
                if let Some(disco_key) = lookup.resolve(peer_id) {
                    tokio::select! {
                        biased;
                        res = sock.send_wireguard_batch(&disco_key, &pkts) => {
                            if let Err(e) = res {
                                tracing::trace!(error = %e, "sending direct packet");
                            }
                        }
                        _ = shutdown.changed() => {
                            ts_packet::pool::recycle_packet_vec(pkts);
                            return;
                        }
                    }
                } else {
                    tracing::trace!(%peer_id, "dropping direct packet for peer without disco key");
                }
                ts_packet::pool::recycle_packet_vec(pkts);
            }
            idle_wait = Some(TX_IDLE_TRIM_AFTER);
            smoltcp_trim_due = Some(std::time::Instant::now() + SMOLTCP_IDLE_TRIM_TTL);
        }
    }
}

pub(super) fn receive_batching_enabled() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::env::var("TS_DISABLE_RX_BATCH").as_deref() != Ok("1")
    }
    #[cfg(not(target_os = "linux"))]
    {
        ts_netstack_smoltcp::netcore::experiment::enabled(
            ts_netstack_smoltcp::netcore::experiment::RX_BATCH,
        )
    }
}

/// Split only downstream work; the kernel/pump batch and its owned buffers stay intact.
/// No detached tasks or new queue: per-peer order and channel failure semantics are unchanged.
pub(super) async fn handoff_received(
    to_dataplane: &UnderlayToDataplane,
    peer_id: PeerId,
    packets: Vec<ts_packet::PacketMut>,
    limit: usize,
) -> bool {
    debug_assert!(limit > 0);
    if packets.len() <= limit {
        return to_dataplane.send((peer_id, packets)).is_ok();
    }
    let mut packets = packets.into_iter();
    loop {
        let chunk = packets.by_ref().take(limit).collect();
        if to_dataplane.send((peer_id, chunk)).is_err() {
            return false;
        }
        if packets.len() == 0 {
            return true;
        }
        // A chunk also bounds netstack deferred-wake latency. Yield after publishing, never
        // while holding the WG state or an admission lock, and never wait to fill a chunk.
        tokio::task::yield_now().await;
    }
}

/// The instant path discovery is scheduled against: tokio's clock, the one the discovery timers
/// tick on, so a test that pauses it drives the whole schedule. Outside such a test it is
/// `Instant::now()`.
pub(super) fn discovery_now() -> std::time::Instant {
    tokio::time::Instant::now().into_std()
}

/// Periodically (re)ping candidate endpoints to confirm and keep direct paths alive, and drive
/// zero-overhead rapid blackhole probing whenever outbound direct traffic goes unanswered. Only
/// peers with recent traffic are pinged; see [`MagicSock::send_pings_at`] and
/// [`MagicSock::drive_fast_failover_at`].
pub(super) async fn run_pinger(
    sock: Arc<MagicSock>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut next_tick = tokio::time::Instant::now();
    let fast_notify = sock.fast_failover_notify();
    let fast_idle_notify = sock.fast_idle_notify();
    let mut next_fast_wait: Option<Duration> = None;

    while !*shutdown.borrow() {
        let drive_fast = match next_fast_wait {
            Some(wait) => {
                let wait = wait.max(Duration::from_millis(1));
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    _ = tokio::time::sleep(wait) => true,
                    _ = fast_notify.notified() => true,
                    _ = fast_idle_notify.notified() => {
                        if !sock.has_fast_work() {
                            next_fast_wait = None;
                            continue;
                        }
                        true
                    }
                    () = tokio::time::sleep_until(next_tick) => {
                        next_tick = tokio::time::Instant::now() + ping_interval_delay();
                        false
                    }
                }
            }
            None => {
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    _ = fast_notify.notified() => true,
                    () = tokio::time::sleep_until(next_tick) => {
                        next_tick = tokio::time::Instant::now() + ping_interval_delay();
                        false
                    }
                }
            }
        };

        if drive_fast {
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                res = sock.drive_fast_failover_at(discovery_now()) => match res {
                    Ok(wait) => next_fast_wait = wait,
                    Err(e) => {
                        tracing::trace!(error = %e, "driving fast blackhole probes");
                        next_fast_wait = None;
                    }
                },
            }
        } else {
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                res = sock.send_pings_at(discovery_now()) => {
                    if let Err(e) = res {
                        tracing::trace!(error = %e, "sending disco pings");
                    }
                }
            }
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                res = sock.drive_fast_failover_at(discovery_now()) => {
                    next_fast_wait = res.unwrap_or(None);
                }
            }
        }
        if sock.has_tcp443_fallback() {
            let probe_now = discovery_now();
            for peer in sock.collect_tcp443_recovery_probe_peers(probe_now) {
                drop(sock.send_discovery_pings(&peer, probe_now).await);
            }
        }
    }
}

/// Periodically send active STUN Binding Requests to the derp map's STUN servers from the one
/// bound underlay socket (skipped completely when `only_tcp_443()` is enabled, `[M-11]`).
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_stun_prober(
    sock: Arc<MagicSock>,
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    multiderp: ActorRef<Multiderp>,
    stun_cursor: Arc<Mutex<usize>>,
    activity: DatapathActivity,
    force_background_stun: Arc<AtomicBool>,
    live_self_node_seen: Arc<AtomicBool>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    // Re-randomize the delay every cycle (Go re-arms `periodicReSTUNTimer` with a fresh
    // `RandomDurationBetween(20s, 26s)` each time) rather than using a fixed `interval`, so the
    // sweep cadence is jittered and never a deterministic beat. No leading immediate sweep: the
    // disco pong-harvest path already learns reflexives from the first peer ping, so we wait a full
    // jittered delay before the first active sweep (matching Go, whose periodic timer is armed for a
    // future instant, not fired immediately).
    while !*shutdown.borrow() {
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = tokio::time::sleep(stun_probe_delay()) => {
                // Skip the sweep when any of Go's ported stop conditions holds — no peers, or a
                // datapath idle past `SESSION_ACTIVE_TIMEOUT` without control's override (see
                // [`should_do_periodic_restun`]). On-wire-equivalent to Go stopping its periodic
                // timer, and auto-resumes with no netmap change the moment a peer appears or
                // traffic returns.
                if !live_self_node_seen.load(Ordering::Acquire)
                    || sock.only_tcp_443()
                    || !should_do_periodic_restun(&peer_db, &activity, &force_background_stun)
                {
                    continue;
                }

                // Expire reflexive addresses at the sweep, as Go's `determineEndpoints` does
                // (`wgengine/magicsock/magicsock.go:1405`). Skipped sweeps expire nothing, so an
                // idle node keeps advertising its last addresses.
                sock.expire_reflexive();

                // Best-effort: if multiderp is unavailable just skip this round (pong-harvest
                // still runs), matching how the other loops treat multiderp send errors.
                let servers = match multiderp.ask(multiderp::StunServers).await {
                    Ok((servers,)) => servers,
                    Err(e) => {
                        tracing::trace!(error = %e, "querying stun servers from multiderp");
                        continue;
                    }
                };
                probe_stun_servers_once(&sock, &servers, &stun_cursor).await;
            }
        }
    }
}

/// How long the datapath may be idle before the periodic STUN sweep stops — Go magicsock's
/// `sessionActiveTimeout` (45s, `wgengine/magicsock/magicsock.go`).
///
/// Deliberately longer than the ~20-26s sweep cadence, so a node carrying any traffic at all keeps
/// STUNning and only a genuinely quiet datapath goes silent.
pub(super) const SESSION_ACTIVE_TIMEOUT: Duration = Duration::from_secs(45);

/// Whether the periodic STUN sweep has a peer to keep a path open for — Go magicsock's
/// `len(c.peerSet) == 0` stop condition, on its own.
///
/// Returns `true` only when a netmap is loaded *and* it has at least one peer. STUN exists to keep
/// our NAT mapping open so peers can reach us directly; with no configured peer there is nobody to
/// reach, so the sweep is pure waste — and, more importantly for parity, a real `tailscaled` falls
/// quiet on STUN in that state (Go stops its `periodicReSTUNTimer`). A node that keeps emitting
/// Binding Requests every ~23s with no peer is a visible "no peer traffic but steady STUN"
/// fingerprint.
///
/// This is the arm the **on-demand** sweeps ([`DirectManager::re_stun`],
/// [`DirectManager::rebind_and_reprobe`]) use, and only that arm: Go gates on
/// `shouldDoPeriodicReSTUNLocked` inside `periodicReSTUN` alone, so an explicit `Conn.ReSTUN` after
/// a link change re-probes whatever the datapath has been doing. The periodic sweep's full gate is
/// [`should_do_periodic_restun`], which adds the idle arm on top of this one.
///
/// Factored out of [`run_stun_prober`]'s loop so the gate is unit-testable without the actor/timer
/// machinery, mirroring [`probe_stun_servers_once`]. Uses the same `peer_db` snapshot discipline as
/// [`run_call_me_maybe`] (`poisoned_read`, fail-quiet when no netmap is loaded).
pub(super) fn stun_probe_should_run(peer_db: &RwLock<Option<Arc<PeerDb>>>) -> bool {
    let db = poisoned_read(peer_db);
    db.as_ref().is_some_and(|db| {
        db.peers()
            .iter()
            .any(|(id, n)| !n.expired && !n.unsigned_peer_api_only && db.is_tunnel_peer_owner(*id))
    })
}

/// Whether the **periodic** STUN sweep should run this round — the fork's
/// `shouldDoPeriodicReSTUNLocked`.
///
/// Go's version has four stop conditions. Two are ported here:
///
/// 1. **No peers** — [`stun_probe_should_run`], above.
/// 2. **Datapath idle past [`SESSION_ACTIVE_TIMEOUT`]** — `idleFor > sessionActiveTimeout`, where
///    Go's `idleFunc` is the TUN device's `IdleDuration` (wired in `wgengine/userspace.go`). Here it
///    is [`DatapathActivity::idle_duration`], fed by the one overlay->dataplane seam every datapath
///    send crosses. Without this arm a node with peers and no traffic STUNs the derp map's STUN
///    servers every ~23s for its entire life, which is the same "steady STUN with no peer traffic"
///    fingerprint arm 1 exists to avoid — a real `tailscaled` falls quiet 45s after the last packet.
///
/// The idle arm has exactly one override, ported with it: when control sets the `debug-always-stun`
/// node attribute ([`Node::force_background_stun`](ts_control::Node::force_background_stun), Go's
/// `controlknobs.Knobs.ForceBackgroundSTUN`) an idle datapath no longer stops the sweep. It
/// overrides nothing else — arm 1 returns first, so a peerless node stays quiet either way, exactly
/// as in Go. The override exists because the idle stop takes away today's behaviour, and this is
/// control's only way to ask for it back.
///
/// Go's other two arms are **not** ported:
///
/// * **Zero private key** (`c.privateKey.IsZero()`, "not running") is structurally impossible in
///   this tree and is recorded here rather than implemented: the underlay socket is bound with a
///   real disco/node key pair before [`run_stun_prober`] is ever spawned (see the
///   [`bind_underlay_addr`] call in `on_start`, whose failure path leaves the manager inert with no
///   prober at all), so there is no state in which this task runs without a key.
/// * **Network down / homeless** (`c.networkDown()`, `c.homeless`) needs an OS link-state backend
///   `ts_netmon` does not have yet; it is deliberately left out rather than faked from something
///   weaker, since guessing "the network is down" wrongly would stop STUN on a working node.
pub(super) fn should_do_periodic_restun(
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    activity: &DatapathActivity,
    force_background_stun: &AtomicBool,
) -> bool {
    if !stun_probe_should_run(peer_db) {
        return false;
    }

    if activity.idle_duration() > SESSION_ACTIVE_TIMEOUT {
        // Control asked for the background sweep regardless of idleness (Go's
        // `ForceBackgroundSTUN` knob). `Relaxed`: the flag is a single independent bool written by
        // the actor on each netmap and read here on a ~23s cadence; it orders nothing else.
        return force_background_stun.load(Ordering::Relaxed);
    }

    true
}

/// Send one STUN Binding Request per server for as much of `servers` as the socket will admit this
/// round, resuming from — and advancing — `cursor`.
///
/// The round is sized by [`MagicSock::stun_in_flight_remaining`] rather than by the server list.
/// `send_stun_request` records a transaction id per request and drops anything past its in-flight
/// cap *silently*, so a blind `for server in servers` fan-out over a list longer than that cap
/// emits nothing at all for every entry past it. A real derp map lists well over a cap's worth of
/// FixedAddr-v4 STUN servers (one per server node, across every region), the list order is stable,
/// and a round's sends all land inside the same microsecond — no response can free a slot mid-round
/// — so the blind form probed the same head every sweep and never once reached the tail. `cursor`
/// makes the window rotate: each round resumes where the last stopped, so every server in the list
/// is probed within a few rounds and a head of unreachable servers can no longer mask the rest.
///
/// The per-round volume is unchanged (it was already capped, just by a silent drop instead of by
/// the loop bound). A transient io error still just skips that server for this round rather than
/// aborting the sweep.
///
/// `cursor`'s lock is held for the **whole** round — the budget query, the sends it sizes, and the
/// advance — because two sweeps can run at once: the periodic [`run_stun_prober`] task and
/// [`DirectManager::stun_sweep_once`] inside the actor handler are separate tasks, and the actor
/// mailbox orders actor messages only against each other, not against that task. Reading the cursor
/// and writing it back as two steps let the pair interleave, and both interleavings hurt:
///
/// - Both rounds read the same cursor, so both address the same window and the second round's sends
///   are all silently dropped by the now-full in-flight set — an on-demand `re_stun` that emits
///   nothing while the tail it was meant to reach stays unprobed.
/// - The round that started first advances the cursor, then the round that read the stale cursor
///   stores its own `next` over it and *rewinds* the rotation — by however much the first round had
///   already consumed, and all the way to the head when the first round had consumed the whole
///   budget (the late round then sees budget zero, sends nothing, and parks the cursor back at
///   `start`). Either way it reinstates the tail starvation the cursor exists to prevent.
///
/// Holding the lock across the sends also restores the premise
/// [`MagicSock::stun_in_flight_remaining`] documents: with one round at a time we really are the
/// only inserter between the budget query and the sends, so a round sized by that budget still never
/// trips the fail-safe drop. A sweep that arrives while another is in flight waits, then finds the
/// in-flight set full, sends nothing and leaves the cursor where the first round left it — the
/// pre-existing "an on-demand sweep within `STUN_TX_TTL` of a periodic one is a no-op" behaviour,
/// now reached without corrupting the rotation. The wait is bounded by one round of UDP sends.
///
/// Factored out of [`run_stun_prober`]'s sweep loop so the per-sweep fan-out (including the
/// empty-list no-op when the derp map lists no FixedAddr-v4 STUN servers) is unit-testable without
/// the actor/timer machinery.
pub(super) async fn probe_stun_servers_once(
    sock: &MagicSock,
    servers: &[SocketAddr],
    cursor: &Mutex<usize>,
) {
    // Control put this node in TCP-443-only mode: netcheck's UDP arm is not planned at all, so the
    // round emits nothing and the rotation does not move. Go's netcheck does the same at the same
    // altitude — `runProbes` skips `makeProbePlan` entirely when the knob is set, and skips the ICMP
    // latency probes with it, leaving a report built from its HTTPS measurements alone. This tree's
    // netcheck (`ts_netcheck`) is HTTPS-only by construction — it has no STUN and no ICMP arm at all
    // — so the DERP-latency report it produces is already exactly that report, and the sweep here is
    // the whole of the UDP half that has to stop.
    //
    // `send_stun_request` refuses again underneath this (with `Error::OnlyTcp443`), which is Go's
    // shape too: both the plan and the send check the knob. Skipping here as well keeps the refusal
    // out of the per-server error log, so a skipped probe is never mistaken for a failed one.
    if sock.only_tcp_443() {
        return;
    }

    let mut cursor = cursor.lock().await;
    let (window, next) = stun_probe_window(servers, *cursor, sock.stun_in_flight_remaining());
    for s in window {
        if let Err(e) = sock.send_stun_request(s).await {
            tracing::trace!(error = %e, server = %s, "sending stun binding request");
        }
    }
    *cursor = next;
}

/// The servers one sweep round should probe — at most `budget` of them, starting at `cursor` and
/// wrapping — together with the cursor the next round resumes from.
///
/// Pure so the rotation is unit-testable without a socket: `budget` is the caller's live in-flight
/// budget ([`MagicSock::stun_in_flight_remaining`]) and `cursor` the value the previous round
/// returned. `cursor` is taken modulo the list length, so a derp map that shrinks between rounds
/// cannot push it out of range. `budget` is clamped to the list length so no server is probed twice
/// in one round. An empty list yields an empty round and resets the cursor.
pub(super) fn stun_probe_window(
    servers: &[SocketAddr],
    cursor: usize,
    budget: usize,
) -> (Vec<SocketAddr>, usize) {
    if servers.is_empty() {
        return (Vec::new(), 0);
    }
    let start = cursor % servers.len();
    let take = budget.min(servers.len());
    let window = (0..take)
        .map(|i| servers[(start + i) % servers.len()])
        .collect();
    (window, (start + take) % servers.len())
}

/// Periodically re-evaluate our own candidate endpoints and publish them on the bus when they
/// change, so control can be told where peers may reach us directly. Only republishes on a real
/// change to avoid spamming control with redundant side-band map requests.
///
/// A change is a change in the ordered endpoint list, in the STUN facts or in the port-mapping
/// facets. Go compares endpoints with the order-insensitive `endpointSetsEqual` and the NetInfo
/// facts with `BasicallyEqual`; the STUN group here is sorted so the ordered comparison is stable.
/// The list is published in priority order. A port-mapper state change (`port_map_rx`) wakes the loop at once instead of waiting for
/// the 5 s tick, which stays as the fallback for reflexive addresses learned from pongs.
///
/// Reflexive (STUN-equivalent) endpoints come solely from the disco pong-harvest path on the one
/// bound socket (peers echo our public `src`); we deliberately do **not** run a netcheck-style
/// multi-socket prober for self-endpoint discovery. Such a prober binds its own sockets (including
/// an IPv6 `[::]:0` egress that violates the IPv4-only invariant), so its reflexive mapping would be
/// both a different NAT path and a potential IPv6 leak — which is why the old `ts_netcheck`
/// `StunProber` was removed entirely rather than left dormant in the production binary. Pong-harvest
/// is the leak-safe, parity-correct source for Tier 1.
pub(super) async fn run_advertiser<F, Fut>(
    sock: Arc<MagicSock>,
    mut port_map_rx: tokio::sync::watch::Receiver<Option<ts_control::PortMapFacets>>,
    live_self_node_seen: Arc<AtomicBool>,
    adv_wake: Arc<tokio::sync::Notify>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    publish: F,
) where
    F: Fn(EndpointAdvertisement) -> Fut,
    Fut: core::future::Future<Output = ()>,
{
    let mut next_tick = tokio::time::Instant::now();
    let mut last: Option<EndpointAdvertisement> = None;
    let mut port_map_open = true;

    while !*shutdown.borrow() {
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = adv_wake.notified() => {}
            () = tokio::time::sleep_until(next_tick) => {
                next_tick = tokio::time::Instant::now() + advertise_interval_delay();
            }
            r = port_map_rx.changed(), if port_map_open => {
                // The driver is gone (port mapper off or stopped): keep the tick only.
                port_map_open = r.is_ok();
            }
        }
        if !live_self_node_seen.load(Ordering::Acquire)
            || sock.is_awaiting_post_hop_stun(discovery_now())
        {
            continue;
        }
        let adv = EndpointAdvertisement::current(&sock, *port_map_rx.borrow_and_update());
        if last.as_ref() == Some(&adv) {
            continue;
        }
        last = Some(adv.clone());
        publish(adv).await;
    }
}

/// Where `CallMeMaybe`s are relayed: [`Multiderp`] in production, a recorder in tests.
pub(super) trait DiscoRelay: Send + Sync {
    /// The DERP region to reach `node` on when the netmap gave none for it.
    fn region_for_node(
        &self,
        node: NodePublicKey,
    ) -> impl Future<Output = Option<ts_derp::RegionId>> + Send;

    /// Relay the sealed disco `frame` to `peer` through `region`.
    ///
    /// Returns `false` when the frame was not queued and should be retried.
    fn send_disco(
        &self,
        peer: NodePublicKey,
        region: ts_derp::RegionId,
        frame: Vec<u8>,
    ) -> impl Future<Output = bool> + Send;

    /// Available DERP region IDs for TCP-TLS `:443` fallback rotation when a region stalls.
    fn available_regions(&self) -> impl Future<Output = Vec<u16>> + Send {
        async { Vec::new() }
    }
}

impl DiscoRelay for ActorRef<Multiderp> {
    async fn region_for_node(&self, node: NodePublicKey) -> Option<ts_derp::RegionId> {
        // PeerId lookup + region inference both live in multiderp; ask it.
        match self.ask(multiderp::RegionForNode { node }).await {
            Ok(region) => region,
            Err(e) => {
                tracing::trace!(error = %e, "inferring call-me-maybe relay region");
                None
            }
        }
    }

    async fn send_disco(
        &self,
        peer: NodePublicKey,
        region: ts_derp::RegionId,
        frame: Vec<u8>,
    ) -> bool {
        match self
            .ask(multiderp::SendDisco {
                peer,
                region,
                frame,
            })
            .await
        {
            Ok(queued) => queued,
            Err(e) => {
                tracing::trace!(error = %e, "relaying call-me-maybe to multiderp");
                false
            }
        }
    }

    async fn available_regions(&self) -> Vec<u16> {
        self.ask(multiderp::AvailableRegions)
            .await
            .unwrap_or_default()
    }
}

/// Whether `eps` holds a candidate a remote peer could reach across the internet: a STUN
/// reflexive address or a port mapping. (This gate is a Rust addition; Go's `enqueueCallMeMaybe`
/// sends whatever endpoints it last determined.)
pub(super) fn has_reflexive_candidate(eps: &[SelfEndpoint]) -> bool {
    eps.iter().any(|e| {
        matches!(
            e.ty,
            ts_magicsock::SelfEndpointType::Stun | ts_magicsock::SelfEndpointType::PortMapped
        )
    })
}

/// Whether a `CallMeMaybe` from us is worth sending at all.
///
/// A CallMeMaybe is only actionable to a remote peer if we have a reflexive (STUN-discovered) or
/// port-mapped candidate it can actually reach across the internet; a purely local LAN address is
/// useless to relay over DERP. See [`has_reflexive_candidate`].
pub(super) fn have_reflexive(sock: &MagicSock) -> bool {
    has_reflexive_candidate(&sock.self_endpoints())
}

/// Seal a `CallMeMaybe` to `disco` and relay it to `node_key` over DERP.
///
/// The relay region is the peer's netmap home region when control supplied one, else the inferred
/// region from [`Multiderp::region_for_peer`] (an observed route, or our own home region as a last
/// resort) — the same connectivity-floor inference the route updater uses, so a peer whose netmap
/// carried no region can still be prompted to open a direct path (issue #24: without this the
/// WireGuard floor came up over DERP but the direct upgrade was never even attempted for a
/// no-region peer). The frame carries our [`MagicSock::self_endpoints`] — the same set advertised
/// to control — so no host-identifying address beyond that is disclosed.
/// Prefer an active rotated TCP-TLS `:443` DERP region over the peer's static home region.
pub(crate) fn select_derp_region(
    sock: &MagicSock,
    disco: &DiscoPublicKey,
    static_region: Option<ts_derp::RegionId>,
) -> Option<ts_derp::RegionId> {
    sock.peer_tcp443_derp_region(disco)
        .and_then(|id| std::num::NonZeroU32::new(u32::from(id)).map(ts_derp::RegionId))
        .or(static_region)
}

pub(super) async fn send_call_me_maybe(
    sock: &MagicSock,
    relay: &impl DiscoRelay,
    node_key: NodePublicKey,
    disco: DiscoPublicKey,
    netmap_region: Option<ts_derp::RegionId>,
) {
    if sock.only_tcp_443() {
        return;
    }
    let region = match select_derp_region(sock, &disco, netmap_region) {
        Some(region) => Some(region),
        None => relay.region_for_node(node_key).await,
    };
    let Some(region) = region else { return; };

    let Ok(frame) = sock.seal_call_me_maybe(&disco) else { return; };

    if !relay.send_disco(node_key, region, frame.clone()).await
        && sock.is_peer_in_tcp443_fallback(&disco)
    {
        let available = relay.available_regions().await;
        if let Some(next_id) = sock.rotate_peer_tcp443_derp_region(&disco, &available)
            && let Some(next_nz) = std::num::NonZeroU32::new(u32::from(next_id))
            && ts_derp::RegionId(next_nz) != region
        {
            let _ = relay
                .send_disco(node_key, ts_derp::RegionId(next_nz), frame)
                .await;
        }
    }
}

/// Periodically send a `CallMeMaybe` over DERP to each peer with recent traffic that has no
/// confirmed direct path yet, prompting it to disco-ping our candidate endpoints so a direct path
/// can open.
///
/// Gated on [`MagicSock::best_addr`] being `None`: once a path is confirmed we stop relaying to
/// that peer, so this never spams DERP for peers that are already direct. Gated on
/// [`MagicSock::is_peer_active`] too: Go only sends a `CallMeMaybe` from `sendDiscoPingsLocked`,
/// which runs from `endpoint.send` and `endpoint.heartbeat`, both driven by traffic. A peer we
/// exchange nothing with is left on DERP rather than prompted every few seconds forever.
///
/// We only target peers that have a disco key; see [`send_call_me_maybe`] for the relay region.
pub(super) async fn run_call_me_maybe(
    sock: Arc<MagicSock>,
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    live_self_node_seen: Arc<AtomicBool>,
    relay: impl DiscoRelay,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut next_tick = tokio::time::Instant::now();

    while !*shutdown.borrow() {
        tokio::select! {
            _ = shutdown.changed() => break,
            () = tokio::time::sleep_until(next_tick) => {
                next_tick = tokio::time::Instant::now() + advertise_interval_delay();
                // Skip direct DERP `CallMeMaybe` endpoint advertisements when `relay-only`
                // forbids direct UDP paths or before we have a reflexive/port-mapped candidate.
                let has_reflexive = have_reflexive(&sock);
                if !live_self_node_seen.load(Ordering::Acquire)
                    || sock.only_tcp_443()
                    || !sock.path_policy().allows_direct()
                    || (!has_reflexive && !sock.has_tcp443_fallback())
                {
                    continue;
                }

                // Snapshot the targets under the read lock, then release it before any await.
                // `region` is the netmap home region when control gave one, else `None` to be
                // resolved via the fallback (outside the lock — it's an actor `ask`). We keep the
                // peer either way so a no-region peer is still prompted to go direct.
                let now = discovery_now();
                let targets: Vec<(
                    NodePublicKey,
                    DiscoPublicKey,
                    Option<DiscoPublicKey>,
                    Option<ts_derp::RegionId>,
                )> = {
                    let db = poisoned_read(&peer_db);
                    let Some(db) = db.as_ref() else { continue; };

                    db.peers()
                        .iter()
                        .filter_map(|(peer_id, node)| {
                            if node.expired
                                || node.unsigned_peer_api_only
                                || !db.is_tunnel_peer_owner(*peer_id)
                            {
                                return None;
                            }
                            let disco = node.disco_key?;
                            if !has_reflexive && !sock.is_peer_in_tcp443_fallback(&disco) {
                                return None;
                            }
                            // Only prompt peers with traffic that don't already have a confirmed
                            // direct path.
                            if !sock.is_peer_active(&disco, now) || sock.best_addr(&disco).is_some() {
                                return None;
                            }
                            Some((
                                node.node_key,
                                disco,
                                db.inactive_disco_key(*peer_id),
                                node.derp_region,
                            ))
                        })
                        .collect()
                };

                for (node_key, disco, inactive_disco, netmap_region) in targets {
                    send_call_me_maybe(&sock, &relay, node_key, disco, netmap_region).await;
                    if let Some(alt) = inactive_disco.filter(|k| *k != disco) {
                        send_call_me_maybe(&sock, &relay, node_key, alt, netmap_region).await;
                    }
                }
            }
        }
    }
}

/// Start path discovery for a peer the moment traffic with it resumes — Go magicsock's
/// `endpoint.send`, which arms the heartbeat (`noteTxActivityExtTriggerLocked`) and, with no
/// trusted direct path, pings the peer's candidates and sends a `CallMeMaybe` straight away
/// (`sendDiscoPingsLocked(now, true)`).
///
/// The traffic is reported by [`PeerActivity`], fed by every underlay. Each report marks the peer
/// active on the magicsock, which keeps the periodic pinger and `CallMeMaybe` loop running for it
/// for the next 45s. A peer that was idle until now is also probed here at once, so its first
/// packets leave DERP within a round trip rather than after the next pinger and `CallMeMaybe`
/// ticks.
///
/// Unlike Go, which re-runs discovery on every send while the direct path is untrusted
/// (endpoint.go:1066-1071), only the idle-to-active edge is handled here; a trust lapse during an
/// active session is picked up by the next pinger tick (`PING_INTERVAL`, 2 s) and the
/// `CallMeMaybe` loop (5 s), so the extra delay over Go is at most about 2 s.
pub(super) async fn run_discovery_on_traffic(
    sock: Arc<MagicSock>,
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    activity: PeerActivity,
    live_self_node_seen: Arc<AtomicBool>,
    relay: impl DiscoRelay,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    while !*shutdown.borrow() {
        let batch = tokio::select! {
            _ = shutdown.changed() => break,
            batch = activity.next_batch() => batch,
        };
        if !live_self_node_seen.load(Ordering::Acquire) || sock.only_tcp_443() {
            continue;
        }
        for peer in batch.active {
            discover_on_traffic(&sock, &peer_db, &relay, peer).await;
        }
        for peer in batch.probe {
            probe_after_handshake_response(&sock, &peer_db, peer).await;
        }
    }
}

/// One peer this node just sent a WireGuard handshake response to (see
/// [`PeerActivityBatch::probe`](crate::dataplane::PeerActivityBatch::probe)).
///
/// The peer initiated a session with us. If this node has never pinged it, it holds no trusted
/// direct path, so the response is routed to DERP; with no DERP reachable it is lost, and the
/// initiator retries every 5 s and eventually gives up, even though it can reach us directly. Go
/// avoids this because `endpoint.send` runs discovery for every packet sent without a trusted
/// direct path, the response included (endpoint.go:1066-1071). This fork does not count handshakes
/// as traffic (persistent keepalives make idle sessions rekey every few minutes, see
/// [`PeerActivity`]), so this pings the initiator's candidates once instead: our own pong confirms
/// a path well inside the initiator's next retry, and the response to that retry goes direct.
///
/// Deliberately narrower than [`discover_on_traffic`]: the peer is not marked active and no
/// `CallMeMaybe` is sent, and `send_discovery_pings` sends nothing when a trusted direct path
/// already exists and floors each candidate at one ping per 5 s. An idle session that merely
/// rekeys therefore costs at most one ping per candidate, not a 45 s discovery window.
pub(super) async fn probe_after_handshake_response(
    sock: &MagicSock,
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    peer: PeerId,
) {
    let disco = {
        let db = poisoned_read(peer_db);
        db.as_ref().and_then(|db| {
            let (id, node) = db.get(&peer)?;
            if node.expired || node.unsigned_peer_api_only || !db.is_tunnel_peer_owner(id) {
                return None;
            }
            node.disco_key
        })
    };
    let Some(disco) = disco else {
        return;
    };
    match sock.send_discovery_pings(&disco, discovery_now()).await {
        Ok(0) => {}
        Ok(sent) => tracing::debug!(
            %disco,
            sent,
            "answered a handshake without a trusted direct path; probing the initiator"
        ),
        Err(e) => tracing::debug!(error = %e, %disco, "probing the initiator after a handshake"),
    }
}

/// One peer's report for [`run_discovery_on_traffic`].
///
/// The `CallMeMaybe` goes only when at least one ping went out, as Go's `sendDiscoPingsLocked`
/// requires (`sentAny`, endpoint.go:1394). It is not gated on a reflexive address: Go sends the
/// `CallMeMaybe` with whatever endpoints it last learned (magicsock.go:2680-2685), re-STUNing first
/// only when they are older than 27 s (magicsock.go:2662-2677). The re-STUN is left to the
/// periodic prober here; the periodic `CallMeMaybe` loop keeps its reflexive gate so a peer that
/// can never go direct is not prompted every 5 s.
pub(super) async fn discover_on_traffic(
    sock: &MagicSock,
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    relay: &impl DiscoRelay,
    peer: PeerId,
) {
    let target = {
        let db = poisoned_read(peer_db);
        db.as_ref().and_then(|db| {
            let (id, node) = db.get(&peer)?;
            if node.expired || node.unsigned_peer_api_only || !db.is_tunnel_peer_owner(id) {
                return None;
            }
            Some((
                node.node_key,
                node.disco_key?,
                db.inactive_disco_key(peer),
                node.derp_region,
            ))
        })
    };
    let Some((node_key, disco, inactive_disco, netmap_region)) = target else {
        return;
    };

    let now = discovery_now();
    let _was_idle = sock.note_peer_activity(&disco, now);
    if sock.best_addr(&disco).is_some() {
        // A trusted direct path already exists; the pinger's heartbeat keeps it. Under
        // `RelayPreferred` or when direct is degraded (`wants_relay_standby`), still wake any
        // dormant warm `PeerRelay` VNI so 2-hop relay comparison resumes without a 2s stall.
        if sock.path_policy() == ts_magicsock::PathPolicy::RelayPreferred
            || sock.wants_relay_standby(&disco, now)
        {
            let woke = sock.wake_dormant_relay_paths(&disco, now).await.unwrap_or(0);
            if woke == 0 && sock.wants_relay_standby(&disco, now) {
                sock.relay_standby_notify().notify_one();
            }
        }
        return;
    }

    let woke_relay = match sock.wake_dormant_relay_paths(&disco, now).await {
        Ok(sent) => sent,
        Err(e) => {
            tracing::debug!(error = %e, %disco, "waking dormant relay paths on traffic");
            0
        }
    };
    if woke_relay == 0 && sock.wants_relay_standby(&disco, now) {
        sock.relay_standby_notify().notify_one();
    }

    let sent = match sock.send_discovery_pings(&disco, now).await {
        Ok(sent) => {
            tracing::trace!(%disco, sent, "traffic resumed; starting path discovery");
            sent
        }
        Err(e) => {
            tracing::debug!(error = %e, %disco, "starting path discovery on traffic");
            0
        }
    };
    if sent > 0 {
        send_call_me_maybe(sock, relay, node_key, disco, netmap_region).await;
        if let Some(alt) = inactive_disco.filter(|k| *k != disco) {
            send_call_me_maybe(sock, relay, node_key, alt, netmap_region).await;
        }
    }
}
