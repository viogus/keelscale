//! Direct RX pump, generation-guarded `PeerDb <-> DiscoPublicKey` caches, binding verification,
//! and incremental `PeerDb -> MagicSock` reconciliation.

use super::*;

pub(super) fn verify_binding(
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    observed: &DiscoKeyObserver,
    disco: &DiscoPublicKey,
    claimed_node_key: Option<&NodePublicKey>,
) -> bool {
    let resolved = {
        let db = poisoned_read(peer_db);
        db.as_ref().and_then(|db| {
            let (peer, node, matched) = db.peer_by_known_disco_key(disco)?;
            if node.expired || node.unsigned_peer_api_only || !db.is_tunnel_peer_owner(peer) {
                return None;
            }
            Some((peer, node.node_key, matched, db.is_unverified_tsmp(peer)))
        })
    };
    let Some((peer, node_key, matched, unverified_tsmp)) = resolved else {
        return false;
    };

    let node_key_authenticated = claimed_node_key.is_some();
    let bound = match claimed_node_key {
        Some(claimed) => node_key == *claimed,
        None => true,
    };
    if !bound {
        return false;
    }

    if matched == DiscoKeyMatch::Inactive || (node_key_authenticated && unverified_tsmp) {
        let _ = observed.send(DiscoKeyObserved {
            peer,
            key: *disco,
            node_key_authenticated,
        });
    }

    true
}

/// Generation-guarded 1-entry `DiscoPublicKey -> PeerId` lookup cache for the direct RX hot path.
pub(super) struct CachedDiscoToPeer {
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    peer_db_gen: Arc<AtomicU64>,
    cached: Option<(u64, DiscoPublicKey, PeerId)>,
}

impl CachedDiscoToPeer {
    pub(super) fn new(
        peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
        peer_db_gen: Arc<AtomicU64>,
    ) -> Self {
        Self {
            peer_db,
            peer_db_gen,
            cached: None,
        }
    }

    #[inline]
    pub(super) fn resolve(&mut self, key: DiscoPublicKey) -> Option<PeerId> {
        let cur_gen = self.peer_db_gen.load(Ordering::Acquire);
        if let Some((cached_gen, cached_key, peer_id)) = self.cached
            && cached_gen == cur_gen
            && cached_key == key
        {
            return Some(peer_id);
        }
        let db = poisoned_read(&self.peer_db);
        let snap_gen = self.peer_db_gen.load(Ordering::Acquire);
        let (peer_id, node, _) = db.as_ref()?.peer_by_known_disco_key(&key)?;
        if node.expired
            || node.unsigned_peer_api_only
            || !db.as_ref()?.is_tunnel_peer_owner(peer_id)
        {
            return None;
        }
        self.cached = Some((snap_gen, key, peer_id));
        Some(peer_id)
    }
}

/// Generation-guarded 1-entry `PeerId -> DiscoPublicKey` lookup cache for the direct TX hot path.
pub(crate) struct CachedPeerToDisco {
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    peer_db_gen: Arc<AtomicU64>,
    cached: Option<(u64, PeerId, DiscoPublicKey)>,
}

impl CachedPeerToDisco {
    pub(crate) fn new(
        peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
        peer_db_gen: Arc<AtomicU64>,
    ) -> Self {
        Self {
            peer_db,
            peer_db_gen,
            cached: None,
        }
    }

    #[inline]
    pub(crate) fn resolve(&mut self, id: PeerId) -> Option<DiscoPublicKey> {
        let cur_gen = self.peer_db_gen.load(Ordering::Acquire);
        if let Some((cached_gen, cached_id, disco_key)) = self.cached
            && cached_gen == cur_gen
            && cached_id == id
        {
            return Some(disco_key);
        }
        let db = poisoned_read(&self.peer_db);
        let snap_gen = self.peer_db_gen.load(Ordering::Acquire);
        let db_ref = db.as_ref()?;
        let (_, node) = db_ref.get(&id)?;
        if node.expired || node.unsigned_peer_api_only || !db_ref.is_tunnel_peer_owner(id) {
            return None;
        }
        let disco_key = node.disco_key?;
        self.cached = Some((snap_gen, id, disco_key));
        Some(disco_key)
    }
}

const DIRECT_RX_MAX_BACKOFF: Duration = Duration::from_secs(1);

pub(super) fn direct_rx_backoff(consecutive: u32) -> Option<Duration> {
    let doublings = consecutive.checked_sub(2)?.min(10);
    Some(Duration::from_millis(1 << doublings).min(DIRECT_RX_MAX_BACKOFF))
}

#[derive(Default)]
pub(super) struct InlineRxState {
    dp_weak: Option<std::sync::Weak<ts_dataplane::async_tokio::DataPlane>>,
    snap_cache: ts_dataplane::async_tokio::SnapCache,
    #[cfg(feature = "tun")]
    overlay_gen: u64,
    #[cfg(feature = "tun")]
    overlay: Option<crate::dataplane::WeakDirectOverlayEntry>,
}

pub(super) async fn handoff_received_inline(
    to_dataplane: &UnderlayToDataplane,
    inline_rx: &mut InlineRxState,
    #[cfg_attr(not(feature = "tun"), allow(unused_variables))]
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
    peer_id: PeerId,
    packets: Vec<ts_packet::PacketMut>,
    limit: usize,
) -> bool {
    debug_assert!(limit > 0);
    let Some(bridge) = to_dataplane
        .direct_bridge()
        .filter(|b| b.is_rx_inline_enabled())
    else {
        return handoff_received(to_dataplane, peer_id, packets, limit).await;
    };
    if to_dataplane.is_closed() {
        ts_packet::pool::recycle_packet_vec(packets);
        return false;
    }
    let mut dp = inline_rx.dp_weak.as_ref().and_then(std::sync::Weak::upgrade);
    if dp.is_none() {
        inline_rx.dp_weak = bridge.dataplane_weak();
        dp = inline_rx.dp_weak.as_ref().and_then(std::sync::Weak::upgrade);
    }
    let Some(dp) = dp else {
        return handoff_received(to_dataplane, peer_id, packets, limit).await;
    };

    let chunk_cap = limit.clamp(1, 128);
    enum ChunkSource {
        Single(Option<Vec<ts_packet::PacketMut>>),
        Multi(std::vec::IntoIter<ts_packet::PacketMut>),
    }
    impl ChunkSource {
        #[inline]
        fn next_chunk(&mut self, cap: usize) -> Option<Vec<ts_packet::PacketMut>> {
            match self {
                Self::Single(slot) => slot.take(),
                Self::Multi(iter) => {
                    let rem = iter.len();
                    if rem == 0 {
                        return None;
                    }
                    let take = rem.min(cap);
                    let mut v = ts_packet::pool::acquire_packet_vec(take);
                    v.extend(iter.by_ref().take(take));
                    Some(v)
                }
            }
        }

        #[inline]
        fn has_more(&self) -> bool {
            match self {
                Self::Single(slot) => slot.is_some(),
                Self::Multi(iter) => iter.len() > 0,
            }
        }

        fn recycle_remaining(self) {
            match self {
                Self::Single(Some(v)) => ts_packet::pool::recycle_packet_vec(v),
                Self::Single(None) => {}
                Self::Multi(iter) => ts_packet::pool::recycle_batch(iter),
            }
        }
    }

    let mut source = if packets.len() <= chunk_cap {
        ChunkSource::Single(Some(packets))
    } else {
        ChunkSource::Multi(packets.into_iter())
    };

    while let Some(chunk) = source.next_chunk(chunk_cap) {
        if dp.is_halted() {
            ts_packet::pool::recycle_packet_vec(chunk);
            source.recycle_remaining();
            return false;
        }

        // CRITICAL: inspect encrypted WireGuard frame header BEFORE in-place AEAD decryption!
        to_dataplane.note_activity(peer_id, &chunk);

        // Check liveness without holding strong `Arc` handles across `process_inbound_inline`.
        #[cfg(feature = "tun")]
        let direct_ov_id = {
            let cur_ov_gen = bridge.overlay_gen();
            if inline_rx.overlay_gen != cur_ov_gen {
                let (snap_gen, snap_ov) = bridge.overlay_snapshot();
                inline_rx.overlay_gen = snap_gen;
                inline_rx.overlay = snap_ov;
            }
            if bridge.is_overlay_gen_dead(inline_rx.overlay_gen) {
                None
            } else {
                inline_rx
                    .overlay
                    .as_ref()
                    .filter(|ov| ov.target.is_alive())
                    .map(|ov| ov.id)
            }
        };
        #[cfg(not(feature = "tun"))]
        let direct_ov_id: Option<ts_transport::OverlayTransportId> = None;

        let Ok(direct_tun_pkts) = dp
            .process_inbound_inline(&mut inline_rx.snap_cache, peer_id, false, chunk, direct_ov_id)
            .await
        else {
            source.recycle_remaining();
            return false;
        };

        #[cfg(feature = "tun")]
        if let Some(mut tun_pkts) = direct_tun_pkts {
            if dp.is_halted() || *shutdown.borrow() {
                ts_packet::pool::zeroize_and_recycle_packet_vec(tun_pkts);
                source.recycle_remaining();
                return false;
            }
            if tun_pkts.is_empty() {
                ts_packet::pool::recycle_packet_vec(tun_pkts);
            } else if let Some(ov) = inline_rx.overlay.as_ref() {
                match &ov.target {
                    crate::dataplane::WeakDirectOverlayTarget::SingleQueue {
                        tun: weak_tun,
                        idle_trim_armed,
                        idle_trim_notify,
                    } => {
                        if let Some(tun_dev) = weak_tun.upgrade() {
                            use ts_transport::OverlayTransport as _;
                            let tun_mtu = tun_dev.mtu();
                            for pkt in tun_pkts.iter_mut() {
                                crate::tun_actor::clamp_tcp_syn_mss_in_place(pkt.as_mut(), tun_mtu);
                            }
                            let z_drain =
                                crate::tun_actor::ZeroizingIter::new(tun_pkts.drain(..));
                            let send_res = tokio::select! {
                                biased;
                                _ = shutdown.changed() => None,
                                res = tun_dev.send(z_drain) => Some(res),
                            };
                            ts_packet::pool::recycle_packet_vec(tun_pkts);
                            match send_res {
                                Some(Ok(())) => {}
                                Some(Err(e)) => {
                                    tracing::warn!(error = %e, "tun inline send error");
                                }
                                None => {
                                    source.recycle_remaining();
                                    return false;
                                }
                            }
                            if let (Some(armed), Some(notify)) =
                                (idle_trim_armed.upgrade(), idle_trim_notify.upgrade())
                            {
                                crate::tun_actor::arm_idle_trim(&armed, &notify);
                            }
                        } else {
                            ts_packet::pool::zeroize_and_recycle_packet_vec(tun_pkts);
                        }
                    }
                    crate::dataplane::WeakDirectOverlayTarget::MultiQueue { tun, lanes } => {
                        // `down_queue_worker` arms `idle_trim_armed` after consuming & recycling
                        // each batch, eliminating both lost post-trim wakeups and per-batch
                        // `idle_trim_armed` / `idle_trim_notify` `Weak::upgrade()` traffic on RX.
                        let tun_ok = tun.as_ref().is_none_or(|w| w.strong_count() > 0);
                        if tun_ok && let Some(lanes) = lanes.upgrade() {
                            if !crate::tun_actor::dispatch_plaintext_to_tun_lanes(&lanes, tun_pkts)
                            {
                                bridge.mark_overlay_gen_dead(inline_rx.overlay_gen);
                                tracing::debug!(
                                    overlay_gen = inline_rx.overlay_gen,
                                    "tun multiqueue lane closed; falling back inline RX to overlay channel"
                                );
                            }
                        } else {
                            tracing::debug!(
                                overlay_gen = inline_rx.overlay_gen,
                                "tun multiqueue overlay expired mid-chunk; zeroizing batch"
                            );
                            ts_packet::pool::zeroize_and_recycle_packet_vec(tun_pkts);
                        }
                    }
                }
            } else {
                ts_packet::pool::zeroize_and_recycle_packet_vec(tun_pkts);
            }
        }
        #[cfg(not(feature = "tun"))]
        if let Some(tun_pkts) = direct_tun_pkts {
            ts_packet::pool::zeroize_and_recycle_packet_vec(tun_pkts);
        }

        if source.has_more() {
            tokio::task::yield_now().await;
        }
    }
    true
}

/// Bridge packets received directly from [`MagicSock`] queue `queue_idx` (`0..udp_queue_count()`)
/// into the dataplane (zero-hop inline to TUN when available).
pub(super) async fn run_direct_rx_queue(
    queue_idx: usize,
    sock: Arc<MagicSock>,
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    peer_db_gen: Arc<AtomicU64>,
    to_dataplane: UnderlayToDataplane,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let batching = receive_batching_enabled();
    let linux_batched = cfg!(target_os = "linux") && batching;
    if *shutdown.borrow() {
        return;
    }

    enum PeerBuckets {
        Empty,
        Single(PeerId, Vec<ts_packet::PacketMut>),
        Many(HashMap<PeerId, Vec<ts_packet::PacketMut>>),
    }
    impl PeerBuckets {
        #[inline]
        fn push(&mut self, peer: PeerId, pkt: ts_packet::PacketMut, cap_hint: usize) {
            match self {
                Self::Empty => {
                    let mut v = ts_packet::pool::acquire_packet_vec(cap_hint.max(1));
                    v.push(pkt);
                    *self = Self::Single(peer, v);
                }
                Self::Single(existing, v) if *existing == peer => {
                    v.push(pkt);
                }
                Self::Single(_, _) => {
                    let Self::Single(existing, v) = core::mem::replace(self, Self::Empty) else {
                        unreachable!()
                    };
                    let mut map = HashMap::with_capacity(4);
                    map.insert(existing, v);
                    map.entry(peer)
                        .or_insert_with(|| ts_packet::pool::acquire_packet_vec(8))
                        .push(pkt);
                    *self = Self::Many(map);
                }
                Self::Many(map) => {
                    map.entry(peer)
                        .or_insert_with(|| ts_packet::pool::acquire_packet_vec(8))
                        .push(pkt);
                }
            }
        }
    }

    let mut lookup = CachedDiscoToPeer::new(peer_db, peer_db_gen);
    let mut inline_rx = InlineRxState::default();
    let mut rx_batch: Vec<ts_magicsock::ReceivedData> = Vec::with_capacity(128);
    let mut errors: u32 = 0;
    let mut turns: u8 = 0;

    loop {
        if *shutdown.borrow() {
            break;
        }
        let handoff_limit = if linux_batched
            || to_dataplane
                .direct_bridge()
                .is_some_and(|b| b.is_rx_inline_enabled())
        {
            128
        } else {
            usize::MAX
        };
        if batching {
            let received = tokio::select! {
                biased;
                res = sock.recv_data_batch_queue_into(queue_idx, &mut rx_batch) => res,
                _ = shutdown.changed() => break,
            };
            match received {
                Ok(()) => {
                    if errors > 0 {
                        tracing::debug!(errors, "direct recv pump recovered");
                        errors = 0;
                    }
                    if !rx_batch.is_empty() {
                        let cap_hint = rx_batch.len();
                        let mut buckets = PeerBuckets::Empty;
                        for data in rx_batch.drain(..) {
                            if let Some(peer_id) = lookup.resolve(data.from_disco) {
                                buckets.push(peer_id, data.data, cap_hint);
                            } else {
                                ts_packet::pool::recycle_packet(data.data);
                            }
                        }
                        match buckets {
                            PeerBuckets::Empty => {}
                            PeerBuckets::Single(peer_id, pkts) => {
                                if !handoff_received_inline(
                                    &to_dataplane,
                                    &mut inline_rx,
                                    &mut shutdown,
                                    peer_id,
                                    pkts,
                                    handoff_limit,
                                )
                                .await
                                {
                                    tracing::error!("underlay receive channel closed");
                                    return;
                                }
                            }
                            PeerBuckets::Many(mut groups) => {
                                let mut iter = groups.drain();
                                for (peer_id, pkts) in iter.by_ref() {
                                    if !handoff_received_inline(
                                        &to_dataplane,
                                        &mut inline_rx,
                                        &mut shutdown,
                                        peer_id,
                                        pkts,
                                        handoff_limit,
                                    )
                                    .await
                                    {
                                        for (_, rest_pkts) in iter {
                                            ts_packet::pool::recycle_packet_vec(rest_pkts);
                                        }
                                        tracing::error!("underlay receive channel closed");
                                        return;
                                    }
                                }
                            }
                        }
                    }
                    turns = turns.saturating_add(1);
                    if turns >= 16 {
                        turns = 0;
                        tokio::task::yield_now().await;
                    }
                }
                Err(e) => {
                    errors = errors.saturating_add(1);
                    if errors.is_power_of_two() {
                        tracing::warn!(error = %e, consecutive = errors, "direct recv pump error");
                    }
                    if to_dataplane.is_closed() {
                        break;
                    }
                    if let Some(wait) = direct_rx_backoff(errors) {
                        tokio::select! {
                            biased;
                            _ = shutdown.changed() => break,
                            () = tokio::time::sleep(wait) => {}
                        }
                    }
                }
            }
        } else {
            let received = tokio::select! {
                biased;
                res = sock.recv_data_on_queue(queue_idx) => res,
                _ = shutdown.changed() => break,
            };
            match received {
                Ok(Some(data)) => {
                    if errors > 0 {
                        tracing::debug!(errors, "direct recv pump recovered");
                        errors = 0;
                    }
                    if let Some(peer_id) = lookup.resolve(data.from_disco) {
                        let mut single = ts_packet::pool::acquire_packet_vec(1);
                        single.push(data.data);
                        if !handoff_received_inline(
                            &to_dataplane,
                            &mut inline_rx,
                            &mut shutdown,
                            peer_id,
                            single,
                            handoff_limit,
                        )
                        .await
                        {
                            tracing::error!("underlay receive channel closed");
                            return;
                        }
                    } else {
                        ts_packet::pool::recycle_packet(data.data);
                    }
                    turns = turns.saturating_add(1);
                    if turns >= 16 {
                        turns = 0;
                        tokio::task::yield_now().await;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    errors = errors.saturating_add(1);
                    if errors.is_power_of_two() {
                        tracing::warn!(error = %e, consecutive = errors, "direct recv pump error");
                    }
                    if to_dataplane.is_closed() {
                        break;
                    }
                    if let Some(wait) = direct_rx_backoff(errors) {
                        tokio::select! {
                            biased;
                            _ = shutdown.changed() => break,
                            () = tokio::time::sleep(wait) => {}
                        }
                    }
                }
            }
        }
    }
}

pub(super) async fn reconcile_peer_db_to_sock(
    sock: &MagicSock,
    silent_disco: bool,
    previous: Option<&PeerDb>,
    current: &PeerDb,
) {
    sock.set_silent_disco(silent_disco);

    // Build the current live active/inactive key sets up front so the early prune for transferred
    // keys also retains keys newly added or rotated in by this same netmap delta (2B-1).
    let mut live = HashSet::new();
    let mut live_inactive = HashSet::new();
    for (peer_id, node) in current.peers() {
        if node.expired || node.unsigned_peer_api_only || !current.is_tunnel_peer_owner(*peer_id) {
            continue;
        }
        if let Some(disco) = node.disco_key {
            live.insert(disco);
        }
        if let Some(inact) = current.inactive_disco_key(*peer_id) {
            live_inactive.insert(inact);
        }
    }

    let mut transferred = HashSet::new();
    if let Some(prev) = previous {
        for (peer_id, node) in current.peers() {
            if node.expired
                || node.unsigned_peer_api_only
                || !current.is_tunnel_peer_owner(*peer_id)
            {
                continue;
            }
            if let Some(disco) = node.disco_key
                && prev
                    .peer_by_known_disco_key(&disco)
                    .is_some_and(|(oid, _, _)| oid != *peer_id)
            {
                transferred.insert(disco);
            }
            if let Some(inact) = current.inactive_disco_key(*peer_id)
                && prev
                    .peer_by_known_disco_key(&inact)
                    .is_some_and(|(oid, _, _)| oid != *peer_id)
            {
                transferred.insert(inact);
            }
        }
        if !transferred.is_empty() {
            sock.detach_transferred_inactive_disco(&transferred);
            // Keep every key that is live in the current netmap, not only the surviving keys from
            // the previous one: an early prune built solely from `prev` wiped the path/relay/replay
            // state of concurrently-added or freshly-rotated keys before the later reconcile could
            // rebuild it (2B-1).
            let mut keep = live.clone();
            let mut keep_inactive = live_inactive.clone();
            for (oid, n) in prev.peers() {
                if n.expired || n.unsigned_peer_api_only || !prev.is_tunnel_peer_owner(*oid) {
                    continue;
                }
                if let Some(dk) = n.disco_key
                    && !transferred.contains(&dk)
                {
                    keep.insert(dk);
                }
                if let Some(inact) = prev.inactive_disco_key(*oid)
                    && !transferred.contains(&inact)
                {
                    keep_inactive.insert(inact);
                }
            }
            sock.retain_peers_with_inactive(&keep, &keep_inactive);
        }
    }

    let rotations = disco_observer::disco_key_rotations(previous, current);
    let mut needs_probe = Vec::new();
    for rotation in rotations {
        if transferred.contains(&rotation.current) || transferred.contains(&rotation.previous) {
            continue;
        }
        tracing::info!(
            node_key = %rotation.node_key,
            previous = %rotation.previous,
            current = %rotation.current,
            "peer disco key changed; dropping the direct path built under the old key",
        );
        if sock.changed_active_disco(&rotation.previous, &rotation.current) {
            needs_probe.push(rotation.current);
        }
    }

    // Prune departed peers before applying `set_netmap_endpoints` so removed owners never block
    // immediate endpoint reassignment in the same delta. Keep currently valid inactive disco keys
    // (including the old key during a rotation) so their replay sets survive the prune. But apply
    // every changed/rotated peer's `set_peer_inactive_disco` BEFORE the prune (`Dual 2B-4`): a
    // rotated-out key must already be demoted from a live `by_active` owner to an inactive slot
    // when `retain_peers_with_inactive` runs, else the prune keeps phantom `by_active`/relay-path
    // state for the old key and a later re-addition can bypass `MAX_RELAY_SLOTS` accounting.
    struct PeerUpdate {
        disco: DiscoPublicKey,
        underlay: Vec<SocketAddr>,
        cur_inact: Option<DiscoPublicKey>,
        udp_header_mask: bool,
        udp_header_mask_v2: bool,
        udp_fec: bool,
        unchanged: bool,
    }
    let mut updates = Vec::new();
    for (peer_id, node) in current.peers() {
        if node.expired || node.unsigned_peer_api_only || !current.is_tunnel_peer_owner(*peer_id) {
            continue;
        }
        let Some(disco) = node.disco_key else {
            continue;
        };
        let cur_inact = current.inactive_disco_key(*peer_id);
        let udp_header_mask = node.supports_udp_header_mask();
        let udp_header_mask_v2 = node.supports_udp_header_mask_v2();
        let udp_fec = node.supports_udp_fec();
        let unchanged = !transferred.contains(&disco)
            && cur_inact.is_none_or(|k| !transferred.contains(&k))
            && previous.is_some_and(|prev| {
                prev.is_tunnel_peer_owner(*peer_id)
                    && prev.get(peer_id).is_some_and(|(_, old)| {
                        old.disco_key == Some(disco)
                            && old.underlay_addresses == node.underlay_addresses
                            && old.supports_udp_header_mask() == udp_header_mask
                            && old.supports_udp_header_mask_v2() == udp_header_mask_v2
                            && old.supports_udp_fec() == udp_fec
                    })
                    && prev.inactive_disco_key(*peer_id) == cur_inact
            });
        updates.push(PeerUpdate {
            disco,
            underlay: node.underlay_addresses.clone(),
            cur_inact,
            udp_header_mask,
            udp_header_mask_v2,
            udp_fec,
            unchanged,
        });
    }
    for u in &updates {
        if !u.unchanged {
            sock.set_peer_inactive_disco(u.disco, u.cur_inact);
        }
    }
    sock.retain_peers_with_inactive(&live, &live_inactive);

    for u in &updates {
        if !u.unchanged {
            sock.set_peer_header_mask_version(u.disco, u.udp_header_mask, u.udp_header_mask_v2);
            sock.set_peer_udp_fec(u.disco, u.udp_fec);
            if sock.set_netmap_endpoints(u.disco, u.underlay.iter().copied())
                && !needs_probe.contains(&u.disco)
            {
                needs_probe.push(u.disco);
            }
        }
    }

    let pings = disco_observer::reprobe_rotated_peers(sock, &needs_probe).await;
    if pings > 0 {
        tracing::debug!(
            pings,
            peers = needs_probe.len(),
            "re-probing rotated peers now rather than on the next pinger tick",
        );
    }
}

/// Resolve a peer's advertised capability version (`tailcfg.Node.Cap`) from its node key.
///
/// Backs the [`PeerCapVersionLookup`] the direct manager installs on the magicsock (`None` fails
/// closed for inbound `CallMeMaybeVia`). Keyed on the DERP sender's **node key**, not disco key.
pub(super) fn peer_cap_version_of(
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    node_key: &NodePublicKey,
) -> Option<CapabilityVersion> {
    let db = poisoned_read(peer_db);
    let db = db.as_ref()?;
    let (id, node) = db.get(node_key)?;
    (!node.expired && !node.unsigned_peer_api_only && db.is_tunnel_peer_owner(id))
        .then_some(node.cap)
}

/// Read an [`RwLock`] guarding the peer db, recovering from poisoning rather than cascade-killing
/// dataplane readers on a single mid-write panic.
pub(super) fn poisoned_read<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Write-lock counterpart of [`poisoned_read`].
pub(super) fn poisoned_write<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
