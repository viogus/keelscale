//! Bounded, per-peer coalescing channel forwarding inactive-disco-key sightings from the packet
//! path onto the runtime bus for [`crate::peer_tracker::PeerTracker`].

use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
};

use ts_keys::{DiscoPublicKey, NodePublicKey};
use ts_magicsock::MagicSock;
use ts_transport::PeerId;

use crate::{Env, peer_tracker::PeerDb};

/// A peer sent us a disco frame sealed under one of its two known disco keys, and it was **not**
/// the key we are currently sending to.
///
/// Published by the disco ingress gate (`verify_binding`) and consumed by the peer tracker, which
/// makes that key active (Go [`endpoint.checkAndUpdateDiscoKey`], which compare-and-swaps
/// `endpointDisco.tsmpActive` and then calls `changedActiveDiscoLocked`). Receiving under a key
/// proves the peer holds its private half and is what the peer is really using, so it beats what
/// control last said.
///
/// Only frames that have already passed the disco<->node-key binding check are reported, so this
/// cannot be used by a third party to steer a peer onto a different key. The peer tracker refuses
/// any key that is neither of the peer's two slots regardless.
///
/// [`endpoint.checkAndUpdateDiscoKey`]: https://github.com/tailscale/tailscale/blob/9ea7cba44591e0cd840c6c94d23274dd222059bf/wgengine/magicsock/endpoint.go
#[derive(Debug, Clone, Copy)]
pub struct DiscoKeyObserved {
    /// The peer the frame was attributed to.
    pub peer: PeerId,
    /// The sender disco key the frame was sealed under — the peer's currently-inactive or
    /// previously-unverified TSMP key.
    pub key: DiscoPublicKey,
    /// Whether the inbound disco frame was authenticated against the peer's `NodePublicKey`
    /// (`Ping` or DERP `CallMeMaybe*`), rather than an unauthenticated `Pong`.
    pub node_key_authenticated: bool,
}

const MAX_OBSERVED_DISCO_KEY_PEERS: usize = 1024;

struct ObservedDiscoQueue {
    order: VecDeque<PeerId>,
    latest: HashMap<PeerId, (DiscoPublicKey, bool)>,
}

impl ObservedDiscoQueue {
    fn pop_next(&mut self) -> Option<DiscoKeyObserved> {
        let peer = self.order.pop_front()?;
        let (key, node_key_authenticated) = self.latest.remove(&peer)?;
        Some(DiscoKeyObserved {
            peer,
            key,
            node_key_authenticated,
        })
    }
}

/// Bounded, per-peer coalescing channel the disco ingress gate reports an inactive-key sighting on.
///
/// `verify_binding` runs inside a synchronous verifier callback on the packet path, so it cannot
/// `await` a bus publish; it hands the sighting to [`run_disco_key_observer`], which does. Keying
/// the pending set by [`PeerId`] (`<= MAX_OBSERVED_DISCO_KEY_PEERS`) caps memory strictly to
/// `O(peers)` under packet floods without ever dropping another peer's rotation sighting.
#[derive(Clone)]
pub(crate) struct DiscoKeyObserver {
    state: Arc<std::sync::Mutex<ObservedDiscoQueue>>,
    wake_tx: tokio::sync::mpsc::Sender<()>,
}

impl DiscoKeyObserver {
    pub(crate) fn send(&self, msg: DiscoKeyObserved) -> Result<(), DiscoKeyObserved> {
        if self.wake_tx.is_closed() {
            return Err(msg);
        }
        let should_wake = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(entry) = st.latest.get_mut(&msg.peer) {
                if entry.0 == msg.key {
                    let upgraded = !entry.1 && msg.node_key_authenticated;
                    entry.1 |= msg.node_key_authenticated;
                    upgraded
                } else {
                    *entry = (msg.key, msg.node_key_authenticated);
                    true
                }
            } else {
                if st.order.len() >= MAX_OBSERVED_DISCO_KEY_PEERS
                    && let Some(evicted) = st.order.pop_front()
                {
                    st.latest.remove(&evicted);
                }
                st.order.push_back(msg.peer);
                st.latest
                    .insert(msg.peer, (msg.key, msg.node_key_authenticated));
                true
            }
        };
        if !should_wake {
            return Ok(());
        }
        match self.wake_tx.try_send(()) {
            Ok(()) | Err(tokio::sync::mpsc::error::TrySendError::Full(())) => Ok(()),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(())) => Err(msg),
        }
    }
}

pub(crate) struct DiscoKeyObservedRx {
    state: Arc<std::sync::Mutex<ObservedDiscoQueue>>,
    wake_rx: tokio::sync::mpsc::Receiver<()>,
}

impl DiscoKeyObservedRx {
    pub(crate) fn try_recv(&mut self) -> Result<DiscoKeyObserved, &'static str> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_next()
            .ok_or("empty")
    }

    pub(crate) async fn recv(&mut self) -> Option<DiscoKeyObserved> {
        loop {
            if let Ok(msg) = self.try_recv() {
                return Some(msg);
            }
            if self.wake_rx.recv().await.is_none() {
                return self.try_recv().ok();
            }
        }
    }
}

pub(crate) fn disco_key_observer_channel() -> (DiscoKeyObserver, DiscoKeyObservedRx) {
    let state = Arc::new(std::sync::Mutex::new(ObservedDiscoQueue {
        order: VecDeque::new(),
        latest: HashMap::new(),
    }));
    let (wake_tx, wake_rx) = tokio::sync::mpsc::channel(1);
    (
        DiscoKeyObserver {
            state: Arc::clone(&state),
            wake_tx,
        },
        DiscoKeyObservedRx { state, wake_rx },
    )
}

/// Forward inactive-key sightings from the packet path onto the bus for the peer tracker.
///
/// The tracker is the sole owner of the two-slot disco state, so the switch itself — and the
/// republish that makes the direct manager invalidate the path built under the old key — happens
/// there. Duplicates are expected and harmless: several frames can arrive under the old key before
/// the switch lands, and the tracker no-ops once the key is already active.
pub(super) async fn run_disco_key_observer(
    mut observed: DiscoKeyObservedRx,
    env: Env,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    while !*shutdown.borrow() {
        let msg = tokio::select! {
            _ = shutdown.changed() => break,
            msg = observed.recv() => match msg {
                Some(msg) => msg,
                // Every sender is gone: the verifier closure (and so the socket) has been dropped.
                None => break,
            },
        };

        if let Err(e) = env.publish(msg).await {
            tracing::error!(error = %e, "publishing an observed peer disco key");
        }
    }
}

/// A peer whose *active* disco key changed between two consecutive peer-db snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DiscoKeyRotation {
    pub(super) node_key: NodePublicKey,
    pub(super) previous: DiscoPublicKey,
    pub(super) current: DiscoPublicKey,
}

/// The peers whose active disco key changed from `previous` to `current`.
pub(super) fn disco_key_rotations(
    previous: Option<&PeerDb>,
    current: &PeerDb,
) -> Vec<DiscoKeyRotation> {
    let Some(previous) = previous else {
        return Vec::new();
    };

    current
        .peers()
        .iter()
        .filter_map(|(peer_id, node)| {
            if node.expired
                || node.unsigned_peer_api_only
                || !current.is_tunnel_peer_owner(*peer_id)
            {
                return None;
            }
            let current_key = node.disco_key?;
            if current.get(&current_key).map(|(oid, _)| oid) != Some(*peer_id) {
                return None;
            }
            if previous
                .peer_by_known_disco_key(&current_key)
                .is_some_and(|(oid, _, _)| oid != *peer_id)
            {
                return None;
            }
            let (prev_id, was) = previous.get(&node.node_key)?;
            if prev_id != *peer_id || !previous.is_tunnel_peer_owner(prev_id) {
                return None;
            }
            let previous_key = was.disco_key?;
            (previous_key != current_key).then_some(DiscoKeyRotation {
                node_key: node.node_key,
                previous: previous_key,
                current: current_key,
            })
        })
        .collect()
}

/// Disco-ping every candidate of each peer left without a confirmed path by a disco-key
/// rotation, now rather than on the next pinger tick.
pub(super) async fn reprobe_rotated_peers(sock: &MagicSock, rotated: &[DiscoPublicKey]) -> usize {
    let mut sent = 0;
    for peer in rotated {
        match sock.send_pings_to_peer_now(peer).await {
            Ok(n) => sent += n,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "re-probing a peer whose disco key changed; it stays on DERP until the \
                     periodic pinger re-confirms a path",
                );
            }
        }
    }
    sent
}
