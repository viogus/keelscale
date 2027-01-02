//! Unit tests for peer tracker subsystems.

use ts_control::{Node, StableNodeId, TailnetAddress};

use super::*;

#[cfg(test)]
mod tsmp_disco_key_tests {
    //! Receive side of the TSMP disco-key advertisement, at the point the key is *learned*.
    //!
    //! These exercise [`PeerTracker::learn_disco_key`] — the fork's stand-in for Go
    //! `magicsock.Conn.HandleDiscoKeyAdvertisement` — which is the single place an advertisement
    //! reaches peer state. The wire decode and the "consumed, not delivered" drop are covered in
    //! `ts_packet::tsmp` and `ts_dataplane` respectively.

    use ts_keys::DiscoPublicKey;

    use super::super::*;
    use super::{peer_node, test_env};

    /// The key a peer advertises, and a second one for the re-advertise case.
    const ADVERTISED: [u8; 32] = [0x25u8; 32];
    const READVERTISED: [u8; 32] = [0x5au8; 32];
    /// The (staler) key control has for that same peer, and the one control eventually catches up
    /// to.
    const FROM_CONTROL: [u8; 32] = [0x40u8; 32];
    const CONTROL_CAUGHT_UP: [u8; 32] = [0x0cu8; 32];

    /// The node key of the single peer these tests use.
    const PEER_NODE_KEY: [u8; 32] = [1u8; 32];

    /// A tracker holding one peer with no disco key yet, plus that peer's [`PeerId`].
    fn tracker_with_peer() -> (PeerTracker, PeerId) {
        let mut tracker = PeerTracker::for_test(test_env());
        let node = peer_node("peer", PEER_NODE_KEY);
        let id = tracker.peer_db.upsert(&node);
        (tracker, id)
    }

    /// The peer as CONTROL describes it: the same node, carrying whatever disco key the netmap says
    /// it has (`None` for a peer control has no disco key for at all).
    fn node_from_control(disco_key: Option<[u8; 32]>) -> Node {
        let mut node = peer_node("peer", PEER_NODE_KEY);
        node.disco_key = disco_key.map(DiscoPublicKey::from);
        node
    }

    /// A netmap `Full` carrying just this peer, as control currently describes it.
    fn control_full(disco_key: Option<[u8; 32]>) -> ts_control::PeerUpdate {
        ts_control::PeerUpdate::Full(vec![node_from_control(disco_key)])
    }

    /// A tracker whose single peer arrived through the netmap carrying `disco_key`, exactly as the
    /// actor's handler applies it. Returns the peer's [`PeerId`] too.
    fn tracker_with_control_peer(disco_key: Option<[u8; 32]>) -> (PeerTracker, PeerId) {
        let mut tracker = PeerTracker::for_test(test_env());
        let node = node_from_control(disco_key);
        tracker.apply_peer_update(&control_full(disco_key), local_now());
        let id = tracker
            .peer_db
            .has(&node.node_key)
            .expect("control delivered it");
        (tracker, id)
    }

    /// The disco key the peer db currently holds for `peer` — the effective key every direct-path
    /// consumer resolves against.
    fn effective_key(tracker: &PeerTracker, peer: PeerId) -> Option<DiscoPublicKey> {
        tracker
            .peer_db
            .get(&peer)
            .expect("peer still present")
            .1
            .disco_key
    }

    /// The happy path: an advertised key is applied to the peer AND lands in the disco index, which
    /// is what the direct-path machinery (`direct::DiscoPeerLookup`) reads. Re-advertising the same
    /// key is a no-op; advertising a different one replaces it, retracting the old index entry.
    #[tokio::test]
    async fn advertisement_learns_the_peers_disco_key() {
        let (mut tracker, peer) = tracker_with_peer();
        let key = DiscoPublicKey::from(ADVERTISED);

        assert!(
            tracker.learn_disco_key(peer, key),
            "a first advertisement changes the peer db"
        );
        assert_eq!(
            tracker
                .peer_db
                .get(&peer)
                .expect("peer still present")
                .1
                .disco_key,
            Some(key),
            "the advertised disco key is learned"
        );
        assert_eq!(
            tracker.peer_db.has(&key),
            Some(peer),
            "and is reachable through the disco index the direct path resolves against"
        );

        assert!(
            !tracker.learn_disco_key(peer, key),
            "re-advertising the same key is a no-op (Go counts it 'unchanged' and returns)"
        );

        let rotated = DiscoPublicKey::from(READVERTISED);
        assert!(tracker.learn_disco_key(peer, rotated));
        assert_eq!(
            tracker
                .peer_db
                .get(&peer)
                .expect("peer still present")
                .1
                .disco_key,
            Some(rotated),
            "a later advertisement replaces the key without a netmap update"
        );
        assert_eq!(tracker.peer_db.has(&rotated), Some(peer));
        assert_eq!(
            tracker.peer_db.has(&key),
            None,
            "the superseded key no longer resolves to the peer"
        );
    }

    /// The refusals, each of which must leave the peer db untouched: the zero key is never learned,
    /// and an advertisement never creates a peer.
    #[tokio::test]
    async fn refused_advertisements_change_nothing() {
        let (mut tracker, peer) = tracker_with_peer();

        assert!(
            !tracker.learn_disco_key(peer, DiscoPublicKey::from([0u8; 32])),
            "the zero key is never learned"
        );
        assert_eq!(
            tracker
                .peer_db
                .get(&peer)
                .expect("peer still present")
                .1
                .disco_key,
            None,
            "a zero-key advertisement must not bind the peer to an unusable key"
        );

        // An advertisement for a peer control has never told us about. Go logs "endpoint not found
        // for node" and returns; it must not conjure a peer into existence.
        let unknown = PeerId(4242);
        assert_eq!(tracker.peer_db.get(&unknown), None, "precondition");
        assert!(
            !tracker.learn_disco_key(unknown, DiscoPublicKey::from(ADVERTISED)),
            "an advertisement for an unknown peer is ignored"
        );
        assert_eq!(
            tracker.peer_db.peers().len(),
            1,
            "an advertisement never creates a peer — only control does"
        );
        assert_eq!(
            tracker.peer_db.has(&DiscoPublicKey::from(ADVERTISED)),
            None,
            "and never indexes a key against a peer that does not exist"
        );
    }

    /// The feature's motivating case, end to end: the peer told us a key control has not caught up
    /// with, and then control polls again with the SAME stale key it had before. The advertisement
    /// must survive.
    ///
    /// Go keeps the two keys apart on the endpoint (`endpointDisco.controlKey` /
    /// `tsmpKey`), and `updateFromNode` only rewrites the control side when control's key actually
    /// changed — so a netmap restating the old key never touches the active TSMP key. With a single
    /// field the next map poll silently reverted the peer to control's stale key, which is precisely
    /// the state the advertisement exists to escape.
    #[tokio::test]
    async fn netmap_restating_controls_stale_key_keeps_the_tsmp_key() {
        let (mut tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        let advertised = DiscoPublicKey::from(ADVERTISED);
        assert_eq!(
            effective_key(&tracker, peer),
            Some(DiscoPublicKey::from(FROM_CONTROL)),
            "precondition: the peer starts on the key control gave us"
        );

        assert!(tracker.learn_disco_key(peer, advertised));
        assert_eq!(effective_key(&tracker, peer), Some(advertised));

        // Control polls again, still behind: a `Full` resync, then a `Delta` re-upsert, both
        // carrying the key control already sent.
        tracker.apply_peer_update(&control_full(Some(FROM_CONTROL)), local_now());
        assert_eq!(
            effective_key(&tracker, peer),
            Some(advertised),
            "a Full restating control's stale key must not undo the TSMP-learned key"
        );
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Delta {
                upsert: vec![node_from_control(Some(FROM_CONTROL))],
                remove: vec![],
            },
            local_now(),
        );
        assert_eq!(
            effective_key(&tracker, peer),
            Some(advertised),
            "and neither must a Delta re-upsert of the same node"
        );
        assert_eq!(
            tracker.peer_db.has(&advertised),
            Some(peer),
            "the direct path still resolves the peer by the key it advertised"
        );
        assert_eq!(
            tracker.peer_db.has(&DiscoPublicKey::from(FROM_CONTROL)),
            None,
            "and control's superseded key does not resolve to it"
        );

        // Control finally changes its mind. The new key is recorded in control's slot, but the key
        // the peer itself told us stays active — upstream returns to control's key only when disco
        // is received under it (`endpoint.checkAndUpdateDiscoKey`).
        tracker.apply_peer_update(&control_full(Some(CONTROL_CAUGHT_UP)), local_now());
        assert_eq!(
            effective_key(&tracker, peer),
            Some(advertised),
            "a control-side key change must not preempt an active TSMP-learned key"
        );
        assert_eq!(
            tracker.control_disco_key(
                &PEER_NODE_KEY.into(),
                &ts_control::StableNodeId("peer".to_owned())
            ),
            Some(DiscoPublicKey::from(CONTROL_CAUGHT_UP)),
            "but control's new key IS recorded in control's slot"
        );
    }

    /// An advertisement that merely restates the key control already gave us is still *new*
    /// information — it is the peer itself confirming the key — so Go records it as the TSMP key and
    /// makes it active. Its "unchanged" early return compares `epDisco.keyFromTSMP()`, the
    /// TSMP-learned key specifically, never the effective one.
    ///
    /// The observable consequence, asserted here: once the peer has confirmed the key, control
    /// dropping it (a netmap node with no disco key) leaves the confirmed key in place instead of
    /// blinding the direct path.
    #[tokio::test]
    async fn advertisement_restating_controls_key_is_recorded_as_the_tsmp_key() {
        let (mut tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        let key = DiscoPublicKey::from(FROM_CONTROL);

        assert!(
            tracker.learn_disco_key(peer, key),
            "an advertisement of the key control already sent is recorded, not dropped"
        );
        assert_eq!(
            tracker
                .endpoint_disco
                .get(&PEER_NODE_KEY.into())
                .and_then(EndpointDisco::key_from_tsmp),
            Some(key),
            "it lands in the TSMP slot (Go epDisco.tsmpKey), not only in control's"
        );
        assert!(
            !tracker.learn_disco_key(peer, key),
            "re-advertising it now IS unchanged, and is refused"
        );

        // Control drops the peer's disco key. The key the peer itself confirmed stays active.
        tracker.apply_peer_update(&control_full(None), local_now());
        assert_eq!(
            effective_key(&tracker, peer),
            Some(key),
            "a control key going away hands the active slot to the TSMP-learned key"
        );
        assert_eq!(tracker.peer_db.has(&key), Some(peer));
    }

    /// A `PeersChangedPatch` is a control write like any other: one that says nothing about the
    /// disco key must leave an active TSMP key alone, and one that carries a new key is control
    /// catching up, so it wins.
    ///
    /// The patch path is the subtle one — it starts from the db node, which carries the *effective*
    /// key, so without re-deriving what control last said it would hand the TSMP key back as if
    /// control had sent it.
    #[tokio::test]
    async fn patch_without_a_disco_key_leaves_the_tsmp_key_active() {
        let (mut tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        let advertised = DiscoPublicKey::from(ADVERTISED);
        assert!(tracker.learn_disco_key(peer, advertised));

        // A reachability-only patch (the idle-peer-reconnect case) for the same node.
        let endpoint: std::net::SocketAddr = "203.0.113.9:41641".parse().unwrap();
        let mut patch = ts_control::PeerChange {
            id: 1,
            derp_region: None,
            cap: None,
            cap_map: None,
            underlay_addresses: Some(vec![endpoint]),
            node_key: None,
            disco_key: None,
            node_key_expiry: None,
            online: None,
            last_seen: None,
        };
        tracker.apply_peer_patches(std::slice::from_ref(&patch), local_now());
        assert_eq!(
            effective_key(&tracker, peer),
            Some(advertised),
            "a patch that never mentions the disco key must not revert it to control's"
        );
        assert_eq!(
            tracker
                .peer_db
                .get(&peer)
                .expect("peer still present")
                .1
                .underlay_addresses,
            vec![endpoint],
            "and the patch it DID carry still applied"
        );

        // Now control changes the key through the patch channel. Same rule as the netmap path: the
        // key lands in control's slot, and the active TSMP key is left alone.
        patch.disco_key = Some(DiscoPublicKey::from(CONTROL_CAUGHT_UP));
        tracker.apply_peer_patches(std::slice::from_ref(&patch), local_now());
        assert_eq!(
            effective_key(&tracker, peer),
            Some(advertised),
            "a patch carrying a new disco key does not preempt the active TSMP-learned key either"
        );
        assert_eq!(
            tracker.control_disco_key(
                &PEER_NODE_KEY.into(),
                &ts_control::StableNodeId("peer".to_owned())
            ),
            Some(DiscoPublicKey::from(CONTROL_CAUGHT_UP)),
            "the patched key is still recorded as what control now says"
        );
    }

    /// The rule this whole pair of slots exists to express: once the peer has told us its key over
    /// TSMP, control changing its mind is *recorded* but does not take the active slot back — Go
    /// `endpoint.updateDiscoKey`'s `epDisco.tsmpActive = old.tsmpActive || key.IsZero()`.
    ///
    /// Control is the slower source; a key the peer sent us itself is the better evidence. Upstream
    /// hands the slot back only when disco is actually *received* under control's key
    /// (`endpoint.checkAndUpdateDiscoKey`). Here the peer re-advertising is the path back, and it is
    /// asserted at the end so the sticky rule cannot be read as "the TSMP key is now permanent".
    #[tokio::test]
    async fn a_control_key_change_does_not_preempt_an_active_tsmp_key() {
        let (mut tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        let advertised = DiscoPublicKey::from(ADVERTISED);
        let caught_up = DiscoPublicKey::from(CONTROL_CAUGHT_UP);
        assert!(tracker.learn_disco_key(peer, advertised));

        tracker.apply_peer_update(&control_full(Some(CONTROL_CAUGHT_UP)), local_now());
        assert_eq!(
            effective_key(&tracker, peer),
            Some(advertised),
            "the TSMP-learned key stays active across a control-side change"
        );
        assert_eq!(
            tracker.peer_db.has(&advertised),
            Some(peer),
            "so the direct path still resolves the peer by the key it advertised"
        );
        assert_eq!(
            tracker.peer_db.has(&caught_up),
            None,
            "and control's new key is not what we send to"
        );
        assert_eq!(
            tracker.control_disco_key(
                &PEER_NODE_KEY.into(),
                &ts_control::StableNodeId("peer".to_owned())
            ),
            Some(caught_up),
            "control's new key is recorded all the same — it is not discarded, just not active"
        );

        // Control changing its mind a second time, and then dropping the key entirely, changes
        // nothing about which key is active.
        tracker.apply_peer_update(&control_full(Some(FROM_CONTROL)), local_now());
        tracker.apply_peer_update(&control_full(None), local_now());
        assert_eq!(
            effective_key(&tracker, peer),
            Some(advertised),
            "neither a second control change nor control dropping the key moves the active slot"
        );

        // The peer itself is what moves it: it advertises the key control had been trying to give
        // us, and that advertisement is what we act on.
        assert!(tracker.learn_disco_key(peer, caught_up));
        assert_eq!(
            effective_key(&tracker, peer),
            Some(caught_up),
            "a peer re-advertising moves the active key, because the peer is the evidence"
        );
    }

    /// The sticky flag must not strand a peer that never had a TSMP key: control sending nothing
    /// leaves no key material at all, and the key control sends next must become the active one.
    ///
    /// This is the case Go covers by nil-ing the endpoint's `disco` pointer when both keys are
    /// zero; here [`PeerTracker::upsert_from_control`] drops the entry, so the "no control key means
    /// the TSMP slot is active" flag cannot survive to shadow a later control key with nothing.
    #[tokio::test]
    async fn a_first_control_key_is_active_even_after_control_sent_none() {
        let (mut tracker, peer) = tracker_with_control_peer(None);
        assert_eq!(effective_key(&tracker, peer), None, "precondition");
        assert!(
            tracker.endpoint_disco.is_empty(),
            "a peer with no key material from either source costs no entry"
        );

        tracker.apply_peer_update(&control_full(Some(FROM_CONTROL)), local_now());
        assert_eq!(
            effective_key(&tracker, peer),
            Some(DiscoPublicKey::from(FROM_CONTROL)),
            "control's first key is active — there is no TSMP key for it to defer to"
        );
        assert_eq!(
            tracker.peer_db.has(&DiscoPublicKey::from(FROM_CONTROL)),
            Some(peer)
        );
    }

    /// The other half of `tsmpActive = old.tsmpActive || key.IsZero()`, in the one state where the
    /// left operand is false *and* a TSMP key exists: after disco was received under control's key,
    /// which is upstream's only route back to control holding the active slot
    /// (`endpoint.checkAndUpdateDiscoKey`).
    ///
    /// Two things follow, and neither is obvious from the sticky rule alone. Control's later changes
    /// **do** land, because what is sticky is the flag, not the TSMP key — so this is not "the TSMP
    /// key wins forever", and a peer that genuinely rotated is not stranded. And control *dropping*
    /// its key does not leave the peer with no disco key at all: the `key.IsZero()` operand hands the
    /// slot to the TSMP key still sitting in the other slot, which is why Go only nils the endpoint's
    /// `disco` pointer when **both** keys are zero.
    #[tokio::test]
    async fn control_regains_the_slot_by_being_received_under_and_then_keeps_it() {
        let (mut tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        let from_control = DiscoPublicKey::from(FROM_CONTROL);
        let advertised = DiscoPublicKey::from(ADVERTISED);
        let caught_up = DiscoPublicKey::from(CONTROL_CAUGHT_UP);

        // Get into the state: the peer advertises, then sends disco under control's key anyway, so
        // control's key is active again with the TSMP key demoted but retained.
        assert!(tracker.learn_disco_key(peer, advertised));
        assert!(tracker.observe_disco_key(peer, from_control, true));
        assert_eq!(
            effective_key(&tracker, peer),
            Some(from_control),
            "precondition: control holds the active slot because we received under its key"
        );
        assert_eq!(
            ingress_match(&tracker, advertised),
            Some((peer, peer_db::DiscoKeyMatch::Inactive)),
            "precondition: the TSMP key is demoted, not discarded"
        );

        // Control changes its key. With the TSMP key demoted the sticky operand is false, so this
        // one does take the active slot — the flag is what is sticky, not the TSMP key.
        tracker.apply_peer_update(&control_full(Some(CONTROL_CAUGHT_UP)), local_now());
        assert_eq!(
            effective_key(&tracker, peer),
            Some(caught_up),
            "a demoted TSMP key does not block control's next key from becoming active"
        );
        assert_eq!(
            ingress_match(&tracker, advertised),
            Some((peer, peer_db::DiscoKeyMatch::Inactive)),
            "and the TSMP key is still the peer's other known key for ingress"
        );
        assert_eq!(
            ingress_match(&tracker, from_control),
            None,
            "control's superseded key is not a third slot"
        );

        // Control drops its key entirely. `key.IsZero()` is the operand that carries the peer here:
        // the retained TSMP key becomes active rather than the peer losing disco altogether.
        tracker.apply_peer_update(&control_full(None), local_now());
        assert_eq!(
            effective_key(&tracker, peer),
            Some(advertised),
            "control dropping its key falls back to the TSMP key, not to no key"
        );
        assert_eq!(
            ingress_match(&tracker, advertised),
            Some((peer, peer_db::DiscoKeyMatch::Active))
        );
        assert_eq!(
            tracker.control_disco_key(
                &PEER_NODE_KEY.into(),
                &ts_control::StableNodeId("peer".to_owned())
            ),
            None,
            "control's slot is cleared, so there is no second key to accept"
        );
        assert_eq!(
            ingress_match(&tracker, caught_up),
            None,
            "the key control withdrew stops resolving on ingress"
        );
    }

    /// The TSMP-learned key lives exactly as long as Go's endpoint does: it is dropped when the peer
    /// leaves the netmap, and it is not carried across a node-key rotation (Go builds the rotated
    /// peer a brand-new endpoint, with a brand-new `endpointDisco`).
    #[tokio::test]
    async fn tsmp_key_does_not_outlive_the_peer_or_its_node_key() {
        let (mut tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        assert!(tracker.learn_disco_key(peer, DiscoPublicKey::from(ADVERTISED)));

        // The peer leaves the netmap, then comes back on control's key.
        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![]), local_now());
        assert!(tracker.peer_db.peers().is_empty());
        assert!(
            tracker.endpoint_disco.is_empty(),
            "the departed peer's disco state goes with it"
        );
        tracker.apply_peer_update(&control_full(Some(FROM_CONTROL)), local_now());
        let readded = node_from_control(Some(FROM_CONTROL));
        let peer = tracker.peer_db.has(&readded.node_key).expect("re-added");
        assert_eq!(
            effective_key(&tracker, peer),
            Some(DiscoPublicKey::from(FROM_CONTROL)),
            "a peer that left and rejoined starts from control's key again"
        );

        // Learn a key again, then rotate the node key underneath it.
        assert!(tracker.learn_disco_key(peer, DiscoPublicKey::from(READVERTISED)));
        let mut rotated = node_from_control(Some(FROM_CONTROL));
        rotated.node_key = [2u8; 32].into();
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![rotated.clone()]),
            local_now(),
        );
        let peer = tracker
            .peer_db
            .has(&rotated.node_key)
            .expect("rotated peer");
        assert_eq!(
            effective_key(&tracker, peer),
            Some(DiscoPublicKey::from(FROM_CONTROL)),
            "a key learned under the old node key is not carried onto the new one"
        );
        assert_eq!(
            tracker.endpoint_disco.len(),
            1,
            "and the old node key's state is pruned"
        );
    }

    /// How the peer db resolves `key` for an inbound disco frame: the peer it belongs to and which
    /// of that peer's two slots it matched.
    fn ingress_match(
        tracker: &PeerTracker,
        key: DiscoPublicKey,
    ) -> Option<(PeerId, peer_db::DiscoKeyMatch)> {
        tracker
            .peer_db
            .peer_by_known_disco_key(&key)
            .map(|(id, _node, matched)| (id, matched))
    }

    /// The bead's case, end to end: the peer advertised K2 over TSMP so we send to K2, but it is
    /// still sending disco under the K1 control gave us. That frame must resolve to the peer, and
    /// receiving under K1 must make K1 the key we send to — because it is demonstrably what the
    /// peer uses.
    ///
    /// Go: every inbound disco comparison goes through `endpoint.checkAndUpdateDiscoKey`, which
    /// accepts either slot and compare-and-swaps `tsmpActive` when the key seen is the inactive one.
    #[tokio::test]
    async fn disco_under_the_inactive_key_is_accepted_and_makes_that_key_active() {
        let (mut tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        let from_control = DiscoPublicKey::from(FROM_CONTROL);
        let advertised = DiscoPublicKey::from(ADVERTISED);

        assert!(tracker.learn_disco_key(peer, advertised));
        assert_eq!(
            effective_key(&tracker, peer),
            Some(advertised),
            "precondition: we are sending to the TSMP-learned key"
        );
        assert_eq!(
            ingress_match(&tracker, from_control),
            Some((peer, peer_db::DiscoKeyMatch::Inactive)),
            "control's key is still the peer's other known key, and still resolves on ingress"
        );

        // Disco arrives under control's key: accepted, and it becomes the active one.
        assert!(
            tracker.observe_disco_key(peer, from_control, true),
            "receiving under the inactive key switches the active key"
        );
        assert_eq!(
            effective_key(&tracker, peer),
            Some(from_control),
            "we now send to the key the peer is demonstrably using"
        );
        assert_eq!(
            tracker.peer_db.has(&from_control),
            Some(peer),
            "and it is the key the send-side disco index carries"
        );
        assert_eq!(
            ingress_match(&tracker, from_control),
            Some((peer, peer_db::DiscoKeyMatch::Active))
        );
        assert_eq!(
            ingress_match(&tracker, advertised),
            Some((peer, peer_db::DiscoKeyMatch::Inactive)),
            "the TSMP key is retained in the other slot, so ingress under it still resolves"
        );

        assert!(
            !tracker.observe_disco_key(peer, from_control, true),
            "a second frame under the now-active key changes nothing (and forces no republish)"
        );

        // And it switches back: the peer resumes sending under the key it advertised.
        assert!(tracker.observe_disco_key(peer, advertised, true));
        assert_eq!(effective_key(&tracker, peer), Some(advertised));
        assert_eq!(
            ingress_match(&tracker, from_control),
            Some((peer, peer_db::DiscoKeyMatch::Inactive))
        );
    }

    /// The refusal that is the whole security value of the check: a key belonging to NEITHER slot
    /// is rejected, leaving the peer on the key it was on. Plus the two other refusals Go has —
    /// an unknown peer, and a peer with no disco key material at all (`epDisco == nil`).
    #[tokio::test]
    async fn disco_under_a_key_in_neither_slot_is_refused() {
        let (mut tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        let from_control = DiscoPublicKey::from(FROM_CONTROL);
        let advertised = DiscoPublicKey::from(ADVERTISED);
        let third = DiscoPublicKey::from(READVERTISED);

        assert!(tracker.learn_disco_key(peer, advertised));

        assert!(
            !tracker.observe_disco_key(peer, third, true),
            "a third key is refused: a peer must not move itself onto a key nobody told us about"
        );
        assert_eq!(
            effective_key(&tracker, peer),
            Some(advertised),
            "and the peer stays on the key it was on"
        );
        assert_eq!(
            ingress_match(&tracker, third),
            None,
            "the refused key never becomes resolvable"
        );
        assert_eq!(
            ingress_match(&tracker, from_control),
            Some((peer, peer_db::DiscoKeyMatch::Inactive)),
            "the two real slots are untouched"
        );

        // An unknown peer: like a TSMP advertisement, this never creates one.
        assert!(!tracker.observe_disco_key(PeerId(4242), from_control, true));
        assert_eq!(tracker.peer_db.peers().len(), 1);

        // A peer with no disco key from either source — Go returns false on `epDisco == nil`.
        let (mut bare, bare_peer) = tracker_with_control_peer(None);
        assert_eq!(effective_key(&bare, bare_peer), None, "precondition");
        assert!(
            !bare.observe_disco_key(bare_peer, from_control, true),
            "a peer with no known disco key has no slot for this key to match"
        );
        assert_eq!(effective_key(&bare, bare_peer), None);
    }

    /// A peer that has only ever had one key registers no inactive key at all, so the second index
    /// stays empty and an inbound frame under any other key is refused.
    #[tokio::test]
    async fn a_single_key_peer_has_no_second_slot() {
        let (tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        let from_control = DiscoPublicKey::from(FROM_CONTROL);

        assert_eq!(
            ingress_match(&tracker, from_control),
            Some((peer, peer_db::DiscoKeyMatch::Active))
        );
        assert_eq!(
            ingress_match(&tracker, DiscoPublicKey::from(ADVERTISED)),
            None,
            "no second key was ever learned, so nothing else resolves to this peer"
        );
    }

    /// An advertisement that merely restates control's key must not leave the peer with the same
    /// key in both slots pretending to be two — `inactive_key` reports `None` when the inactive
    /// slot holds the active key, so ingress sees exactly one key.
    #[tokio::test]
    async fn the_same_key_in_both_slots_is_one_key() {
        let (mut tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        let from_control = DiscoPublicKey::from(FROM_CONTROL);

        assert!(tracker.learn_disco_key(peer, from_control));
        assert_eq!(
            tracker
                .endpoint_disco
                .get(&PEER_NODE_KEY.into())
                .and_then(EndpointDisco::inactive_key),
            None,
            "both slots hold the same key, so there is no second key"
        );
        assert_eq!(
            ingress_match(&tracker, from_control),
            Some((peer, peer_db::DiscoKeyMatch::Active))
        );
        assert!(
            !tracker.observe_disco_key(peer, from_control, true),
            "and receiving under it is a no-op, not a switch"
        );
    }

    /// A peer that leaves the netmap takes BOTH its keys with it: the inactive-key index must not
    /// keep attributing frames to a peer that is gone.
    #[tokio::test]
    async fn a_departed_peer_stops_resolving_under_either_key() {
        let (mut tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        let advertised = DiscoPublicKey::from(ADVERTISED);
        assert!(tracker.learn_disco_key(peer, advertised));
        assert!(ingress_match(&tracker, DiscoPublicKey::from(FROM_CONTROL)).is_some());

        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![]), local_now());
        assert_eq!(ingress_match(&tracker, advertised), None);
        assert_eq!(
            ingress_match(&tracker, DiscoPublicKey::from(FROM_CONTROL)),
            None,
            "the inactive key is retracted with the peer, not left dangling"
        );
    }
}

#[cfg(test)]
mod index_eviction_tests {
    //! A departing peer must not evict the index rows of the peer that took its place.
    //!
    //! Control reassigns a churning (typically ephemeral) peer's tailnet IP and MagicDNS name to a
    //! newer node, and the newer node's upsert can reach us before the old node's removal — either
    //! in an earlier `MapResponse`, or reordered inside one batch. Here it is not even a race:
    //! [`PeerTracker::apply_peer_update`] applies a delta's upserts first and its removals second,
    //! so the intra-batch ordering is the one this tree ALWAYS uses. These drive real
    //! [`ts_control::PeerUpdate`]s through that function and assert the lookups an embedder
    //! actually depends on — `peer_by_tailnet_ip` (whois, peerAPI source checks) and
    //! `peer_by_name` — still answer with the live peer.

    use super::super::*;
    use super::{peer_node, test_env};

    /// A peer holding a specific control node id, tailnet address pair and hostname.
    fn peer_at(stable_id: &str, control_id: i64, key: u8, host: u8) -> Node {
        let mut node = peer_node(stable_id, [key; 32]);
        node.id = control_id;
        node.hostname = stable_id.to_string();
        node.tailnet = Some("ts.net".to_string());

        let ipv4: ipnet::Ipv4Net = format!("100.64.0.{host}/32").parse().unwrap();
        let ipv6: ipnet::Ipv6Net = format!("fd7a:115c:a1e0::{host}/128").parse().unwrap();
        node.addresses = vec![ipv4.into(), ipv6.into()];
        node.tailnet_address = ts_control::TailnetAddress { ipv4, ipv6 };
        node.disco_key = Some([key; 32].into());
        node
    }

    fn tailnet_ipv4(host: u8) -> IpAddr {
        format!("100.64.0.{host}").parse().unwrap()
    }

    /// The successor's upsert and the departing peer's removal in ONE delta — the ordering
    /// `apply_peer_update` always applies (upserts, then removals).
    #[tokio::test]
    async fn a_delta_that_replaces_a_peer_keeps_the_successor_addressable() {
        let mut tracker = PeerTracker::for_test(test_env());
        let now = local_now();

        let departing = peer_at("departing", 1, 1, 9);
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Delta {
                upsert: vec![departing.clone()],
                remove: Vec::new(),
            },
            now,
        );
        assert_eq!(
            tracker
                .peer_by_tailnet_ip_opt(tailnet_ipv4(9))
                .map(|n| &n.stable_id),
            Some(&departing.stable_id)
        );

        // Control hands the address and the MagicDNS name to a new node and retires the old one in
        // the same batch.
        let mut successor = peer_at("successor", 2, 2, 9);
        successor.hostname = departing.hostname.clone();
        successor.disco_key = departing.disco_key;

        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Delta {
                upsert: vec![successor.clone()],
                remove: vec![departing.id],
            },
            now,
        );

        assert_eq!(tracker.peer_db.peers().len(), 1, "the old peer is gone");
        assert_eq!(
            tracker
                .peer_by_tailnet_ip_opt(tailnet_ipv4(9))
                .map(|n| &n.stable_id),
            Some(&successor.stable_id),
            "whois and every peerAPI source check resolve through this index"
        );
        assert_eq!(
            tracker
                .peer_by_name_opt("departing.ts.net")
                .map(|n| &n.stable_id),
            Some(&successor.stable_id),
            "the MagicDNS name follows the address to its new owner"
        );
        assert_eq!(
            tracker
                .peer_db
                .get(&successor.disco_key.unwrap())
                .map(|(_id, n)| &n.stable_id),
            Some(&successor.stable_id),
            "and so does the disco key, which is the successor's direct path"
        );
    }

    /// The same replacement split across TWO deltas: the successor arrives in one `MapResponse`,
    /// the departing peer's removal trails in a later one.
    #[tokio::test]
    async fn a_removal_trailing_a_later_upsert_keeps_the_successor_addressable() {
        let mut tracker = PeerTracker::for_test(test_env());
        let now = local_now();

        let departing = peer_at("departing", 1, 1, 9);
        let successor = peer_at("successor", 2, 2, 9);

        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Delta {
                upsert: vec![departing.clone()],
                remove: Vec::new(),
            },
            now,
        );
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Delta {
                upsert: vec![successor.clone()],
                remove: Vec::new(),
            },
            now,
        );
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Delta {
                upsert: Vec::new(),
                remove: vec![departing.id],
            },
            now,
        );

        assert_eq!(tracker.peer_db.peers().len(), 1);
        assert_eq!(
            tracker
                .peer_by_tailnet_ip_opt(tailnet_ipv4(9))
                .map(|n| &n.stable_id),
            Some(&successor.stable_id),
            "a removal that arrives late must not evict the address's live owner"
        );
        assert!(
            tracker
                .whois_opt("100.64.0.9:80".parse().unwrap())
                .is_some(),
            "so whois still identifies the peer that is present and handshaking"
        );
    }

    /// The positive case, through the same path: a peer removed while it still owns its rows is
    /// really gone from every index, so the guard cannot pass by never evicting anything.
    #[tokio::test]
    async fn a_removal_with_no_successor_clears_the_indexes() {
        let mut tracker = PeerTracker::for_test(test_env());
        let now = local_now();

        let peer = peer_at("solo", 1, 1, 9);
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Delta {
                upsert: vec![peer.clone()],
                remove: Vec::new(),
            },
            now,
        );
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Delta {
                upsert: Vec::new(),
                remove: vec![peer.id],
            },
            now,
        );

        assert!(tracker.peer_db.peers().is_empty());
        assert!(tracker.peer_by_tailnet_ip_opt(tailnet_ipv4(9)).is_none());
        assert!(tracker.peer_by_name_opt("solo.ts.net").is_none());
        assert!(tracker.peer_db.get(&peer.node_key).is_none());
        assert!(tracker.peer_db.get(&peer.stable_id).is_none());
        assert!(
            tracker
                .whois_opt("100.64.0.9:80".parse().unwrap())
                .is_none(),
            "a departed peer must not stay attributable by its old address"
        );
    }
}

#[cfg(test)]
mod expiry_tests {
    //! Node-key expiry enforcement at the peer tracker — the port of Go's `expiryManager`
    //! (`ipn/ipnlocal/expiry.go`) wired into this fork's netmap.
    //!
    //! [`ts_control::ExpiryManager`] carries its own unit tests for the decision itself. These
    //! cover the wiring: that the pass runs at the install site, that the state it leaves is
    //! observable through [`StatusNode`], and that the timer catches a peer that expires with **no
    //! netmap in between** — the case the timer exists for.

    use crate::actor::Spawn as _;
    use chrono::TimeDelta;

    use super::super::*;
    use super::{await_peer_count, netmap_with_peers, peer_node, test_env};

    /// A peer with a chosen key expiry, endpoints and a DERP home — the three things the expiry
    /// pass strips.
    fn expiring_peer(
        stable_id: &str,
        key: u8,
        expiry: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Node {
        let mut node = peer_node(stable_id, [key; 32]);
        node.node_key_expiry = expiry;
        node.underlay_addresses = vec!["192.0.2.9:41641".parse().unwrap()];
        node.derp_region = Some(ts_derp::RegionId(core::num::NonZeroU32::new(3).unwrap()));
        node.peerapi_port = Some(8080);
        node
    }

    /// The fail-closed direction here is to **flag, not drop**: Go deliberately keeps an expired
    /// peer in the netmap so callers can give a clear error, and removing it would lose that. The
    /// peer stays addressable by stable id while losing everything that could carry traffic.
    #[tokio::test]
    async fn an_expired_peer_is_flagged_and_kept_not_dropped() {
        let mut tracker = PeerTracker::for_test(test_env());
        let now = local_now();
        let peer = expiring_peer("eXpIrEd", 7, Some(now - TimeDelta::hours(1)));
        let pristine_key = peer.node_key;

        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![peer.clone()]), now);

        let (_id, stored) = tracker
            .peer_db
            .get(&peer.stable_id)
            .expect("the expired peer is KEPT in the netmap, not dropped");
        assert!(stored.expired);
        assert!(
            stored.underlay_addresses.is_empty(),
            "endpoints are cleared"
        );
        assert_eq!(stored.derp_region, None, "the DERP home is cleared");
        assert_eq!(
            stored.node_key,
            ts_keys::node_public_with_bad_old_prefix(pristine_key),
            "the node key is broken, so nothing can handshake with the peer"
        );
        assert_eq!(
            stored.peerapi_addr(),
            None,
            "a peerAPI dial to the expired peer is refused"
        );

        let status = tracker.status_peers();
        assert_eq!(status.len(), 1);
        assert!(status[0].expired, "the state is observable to a watcher");
    }

    /// The negative case: a tagged node carries no key expiry at all (Go's zero `KeyExpiry`) and is
    /// never flagged, however far the clock is pushed.
    #[tokio::test]
    async fn a_peer_with_no_expiry_is_never_flagged() {
        let mut tracker = PeerTracker::for_test(test_env());
        let now = local_now();
        let tagged = expiring_peer("tAgGeD", 8, None);

        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![tagged.clone()]), now);
        assert!(
            tracker
                .reevaluate_expiry(now + TimeDelta::days(3650))
                .is_empty(),
            "a node with no expiry never expires, ten years on"
        );

        let (_id, stored) = tracker
            .peer_db
            .get(&tagged.stable_id)
            .expect("still a peer");
        assert!(!stored.expired);
        assert_eq!(stored.node_key, tagged.node_key, "its key is left alone");
        assert_eq!(stored.underlay_addresses, tagged.underlay_addresses);
        assert_eq!(stored.derp_region, tagged.derp_region);
    }

    /// The case the timer exists for: a peer that is perfectly live when it is installed, and whose
    /// key expiry then passes with **no netmap in between**. `reevaluate_expiry` is what the fired
    /// timer runs.
    #[tokio::test]
    async fn a_peer_that_expires_between_netmaps_is_flagged_by_the_timer_pass() {
        let mut tracker = PeerTracker::for_test(test_env());
        let now = local_now();
        let peer = expiring_peer("lIvE", 9, Some(now + TimeDelta::hours(1)));

        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![peer.clone()]), now);
        let (_id, stored) = tracker.peer_db.get(&peer.stable_id).expect("installed");
        assert!(!stored.expired, "not expired when control handed it to us");

        // No netmap arrives. The clock crosses the peer's expiry.
        let upserts = tracker.reevaluate_expiry(now + TimeDelta::hours(2));

        assert_eq!(upserts.len(), 1, "the peer is re-installed, flagged");
        let (_id, stored) = tracker
            .peer_db
            .get(&peer.stable_id)
            .expect("still kept, just flagged");
        assert!(stored.expired);
        assert!(stored.underlay_addresses.is_empty());
        assert_eq!(stored.derp_region, None);
    }

    /// An already-expired peer must be skipped rather than re-flagged, or the log and the
    /// invalidation it triggers repeat on every pass — and the broken key would be re-broken.
    #[tokio::test]
    async fn an_already_flagged_peer_is_not_reflagged() {
        let mut tracker = PeerTracker::for_test(test_env());
        let now = local_now();
        let peer = expiring_peer("lIvE", 9, Some(now + TimeDelta::hours(1)));
        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![peer.clone()]), now);

        let later = now + TimeDelta::hours(2);
        assert_eq!(tracker.reevaluate_expiry(later).len(), 1);
        let after_first = tracker
            .peer_db
            .get(&peer.stable_id)
            .expect("kept")
            .1
            .clone();

        assert!(
            tracker.reevaluate_expiry(later).is_empty(),
            "the second pass reports no transition, so nothing is re-published"
        );
        assert_eq!(
            tracker.peer_db.get(&peer.stable_id).expect("kept").1,
            &after_first,
            "and nothing is mutated a second time"
        );
    }

    /// End to end through the LIVE actor, which is the only thing that proves the wiring: a peer
    /// that is live when the netmap installs it, and whose key then expires while the map poll sits
    /// idle, is flagged by the timer alone. If the timer were never armed — or its firing never
    /// re-ran the pass — the peer would keep its endpoints, its DERP home and a usable node key
    /// until control happened to send another netmap.
    #[tokio::test]
    async fn a_key_expiring_with_no_netmap_in_between_is_caught_by_the_live_timer() {
        let env = test_env();
        let live = PeerTracker::spawn(env.clone());
        assert!(live.ask(AllPeers).await.expect("started").is_empty());

        // Expires shortly, but strictly in the future: the install-time pass must NOT flag it. The
        // window has to outlast actor start + publish + one ask on a loaded box, hence seconds
        // rather than milliseconds; the test does not wait it out, it only waits for the wall clock
        // to cross it (below).
        let expiry = local_now() + TimeDelta::seconds(2);
        let peer = expiring_peer("sHoRtLiVeD", 4, Some(expiry));
        env.publish(Arc::new(netmap_with_peers(vec![peer.clone()])))
            .await
            .expect("publish netmap");

        let installed = await_peer_count(&live, 1).await;
        assert!(
            local_now() < expiry,
            "the install has to finish inside the window, or this test is not testing the timer"
        );
        assert!(
            !installed[0].expired,
            "still live when control handed it to us"
        );

        // Let the key really expire on the wall clock the pass reads...
        while local_now() <= expiry {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        // ...then jump the runtime's timer wheel past the armed delay (the peer's expiry plus Go's
        // slack) so the timer fires now instead of ten seconds from now. No netmap in between.
        tokio::time::pause();
        tokio::time::advance(std::time::Duration::from_secs(
            ts_control::EXPIRY_TIMER_SLACK_SECS as u64 + 5,
        ))
        .await;
        tokio::time::resume();

        let flagged = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let peers = live.ask(AllPeers).await.expect("peer tracker is alive");
                if peers.first().is_some_and(|p| p.expired) {
                    return peers;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the expiry timer flagged the peer with no netmap in between");

        assert_eq!(flagged.len(), 1, "flagged, not dropped");
        assert!(flagged[0].underlay_addresses.is_empty());
        assert_eq!(flagged[0].derp_region, None);
        assert_eq!(
            flagged[0].node_key,
            ts_keys::node_public_with_bad_old_prefix(peer.node_key)
        );
    }

    /// The recovery path, through the channel that actually carries it: control extends an expired
    /// peer's key with a `PeerChange` that restates only `KeyExpiry`. The peer has to come back
    /// with its direct candidates and its home DERP, not merely with a usable node key — flagging
    /// cleared all three, the patch restates none of them, and a peer that is un-expired but has
    /// neither an endpoint nor a DERP home is unroutable until the next full netmap.
    #[tokio::test]
    async fn an_expiry_only_patch_restores_the_peers_routes() {
        let mut tracker = PeerTracker::for_test(test_env());
        let now = local_now();
        let peer = expiring_peer("eXtEnDeD", 6, Some(now - TimeDelta::hours(1)));

        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![peer.clone()]), now);
        assert!(
            tracker
                .peer_db
                .get(&peer.stable_id)
                .expect("kept")
                .1
                .expired,
            "flagged on the way in"
        );

        // Exactly the shape of a `PeerChange` that only extends the key's life.
        let patch = ts_control::PeerChange {
            id: peer.id,
            derp_region: None,
            cap: None,
            cap_map: None,
            underlay_addresses: None,
            node_key: None,
            disco_key: None,
            node_key_expiry: Some(now + TimeDelta::days(30)),
            online: None,
            last_seen: None,
        };
        tracker.apply_peer_patches(std::slice::from_ref(&patch), now);

        let (_id, stored) = tracker.peer_db.get(&peer.stable_id).expect("still a peer");
        assert!(!stored.expired, "the extension un-expires the peer");
        assert_eq!(stored.node_key, peer.node_key, "its real node key is back");
        assert_eq!(
            stored.underlay_addresses, peer.underlay_addresses,
            "and its direct-path candidates"
        );
        assert_eq!(
            stored.derp_region, peer.derp_region,
            "and its home DERP route"
        );
        assert_eq!(
            stored.peerapi_addr(),
            peer.peerapi_addr(),
            "so a peerAPI dial to it is answerable again"
        );
    }

    /// The lookup a caller holding an older [`Node`] snapshot refreshes it through, end to end
    /// through the live actor: `tailscale::Device::send_file` re-reads the peer by stable id so it
    /// refuses an expired peer with the reason instead of dialing a broken one and reporting a
    /// timeout. Also pins that the query answers *immediately* before the first netmap — queueing
    /// it (as [`PeerByName`] does) would park a send behind a netmap that may never arrive.
    #[tokio::test]
    async fn peer_by_stable_id_answers_with_the_current_flagged_record() {
        let env = test_env();
        let live = PeerTracker::spawn(env.clone());

        let peer = expiring_peer("eXpIrEd", 7, Some(local_now() - TimeDelta::hours(1)));

        // Before any netmap: an immediate `None`, not a queued reply.
        let unknown = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            live.ask(PeerByStableId {
                stable_id: peer.stable_id.clone(),
            }),
        )
        .await
        .expect("the query answers without waiting for a netmap")
        .expect("peer tracker is alive");
        assert_eq!(unknown, None);

        env.publish(Arc::new(netmap_with_peers(vec![peer.clone()])))
            .await
            .expect("publish netmap");
        await_peer_count(&live, 1).await;

        let current = live
            .ask(PeerByStableId {
                stable_id: peer.stable_id.clone(),
            })
            .await
            .expect("peer tracker is alive")
            .expect("the expired peer is kept, so it is still resolvable by stable id");
        assert!(
            current.expired,
            "the record carries the flag, not the stale state"
        );
        assert_eq!(
            current.peerapi_addr(),
            None,
            "so a peerAPI dial resolved from it is refused"
        );
    }

    #[tokio::test]
    async fn peer_by_node_key_is_immediate_and_drops_expired_or_removed_peers() {
        let env = test_env();
        let live = PeerTracker::spawn(env.clone());

        let active = peer_node("aCtIvE", [11u8; 32]);
        let expired = expiring_peer("eXpIrEd", 12, Some(local_now() - TimeDelta::hours(1)));

        // Before any netmap: must return None immediately without queueing.
        let before = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            live.ask(PeerByNodeKey {
                key: active.node_key,
            }),
        )
        .await
        .expect("PeerByNodeKey must answer without waiting for a netmap")
        .expect("peer tracker is alive");
        assert_eq!(before, None);

        env.publish(Arc::new(netmap_with_peers(vec![
            active.clone(),
            expired.clone(),
        ])))
        .await
        .expect("publish initial netmap");
        await_peer_count(&live, 2).await;

        let got_active = live
            .ask(PeerByNodeKey {
                key: active.node_key,
            })
            .await
            .expect("peer tracker is alive")
            .expect("active peer must be found by node key");
        assert_eq!(got_active.node_key, active.node_key);
        assert!(!got_active.expired);

        // An expired peer's nk_idx entry is rewritten with BAD_OLD_PREFIX, or flagged expired.
        let got_expired = live
            .ask(PeerByNodeKey {
                key: expired.node_key,
            })
            .await
            .expect("peer tracker is alive");
        assert!(
            got_expired.as_ref().is_none_or(|p| p.expired),
            "expired peer must either miss original-key lookup or carry expired=true"
        );

        // Removing the active peer drops it from PeerByNodeKey immediately.
        env.publish(Arc::new(netmap_with_peers(vec![expired])))
            .await
            .expect("publish netmap without active peer");
        await_peer_count(&live, 1).await;

        let after_remove = live
            .ask(PeerByNodeKey {
                key: active.node_key,
            })
            .await
            .expect("peer tracker is alive");
        assert_eq!(after_remove, None);
    }

    /// `MapResponse.ControlTime` is the reason the comparison is exact rather than approximate: a
    /// node whose own clock is hours behind control's must still see a peer as expired.
    #[tokio::test]
    async fn a_control_time_delta_decides_expiry_against_controls_clock() {
        let mut tracker = PeerTracker::for_test(test_env());
        let now = local_now();
        // Local time says this expires in an hour.
        let peer = expiring_peer("sKeWeD", 5, Some(now + TimeDelta::hours(1)));

        // Control's clock is two hours ahead of ours, so by control's reckoning it went an hour ago.
        tracker
            .expiry
            .on_control_time(now + TimeDelta::hours(2), now);
        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![peer.clone()]), now);

        let (_id, stored) = tracker.peer_db.get(&peer.stable_id).expect("kept");
        assert!(
            stored.expired,
            "expiry is judged against control's clock, not this host's"
        );
    }
}

pub(crate) fn test_env() -> Env {
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    Env::new(
        ts_keys::NodeState::generate(),
        shutdown_rx,
        crate::env::ForwarderConfig {
            accept_routes: false,
            snat_subnet_routes: true,
            accept_dns: true,
            exit_node: None,
            forward_routes: Vec::new(),
            forward_tcp_ports: Vec::new(),
            forward_udp_ports: Vec::new(),
            forward_all_ports: false,
            forward_exit_egress: false,
            block_incoming: false,
            exit_node_allow_host_lan: false,
            exit_proxy: None,
            exit_node_dns: None,
            peerapi_port: None,
            enable_ipv6: false,
            wireguard_listen_port: None,
            wireguard_port_pinned: false,
            network_monitor: false,
            port_mapper: None,
            persistent_keepalive_interval: None,
        },
    )
}

/// A minimal peer [`Node`] carrying `node_key`.
///
/// `pub(crate)` so the cold-start replay tests in `control_runner` build their peers the same way
/// this module's TKA tests do — both run the same filter, and a second hand-rolled fixture could
/// drift from it.
pub(crate) fn peer_node(stable_id: &str, node_key: [u8; 32]) -> Node {
    Node {
        id: 1,
        stable_id: StableNodeId(stable_id.to_string()),
        hostname: stable_id.to_string(),
        user_id: 0,
        tailnet: Some("ts.net".to_string()),
        tags: Vec::new(),
        addresses: vec![
            "100.64.0.1/32".parse().unwrap(),
            "fd7a:115c:a1e0::1/128".parse().unwrap(),
        ],
        tailnet_address: TailnetAddress {
            ipv4: "100.64.0.1/32".parse().unwrap(),
            ipv6: "fd7a:115c:a1e0::1/128".parse().unwrap(),
        },
        node_key: node_key.into(),
        node_key_expiry: None,
        expired: false,
        online: None,
        last_seen: None,
        machine_key: None,
        disco_key: None,
        accepted_routes: Vec::new(),
        underlay_addresses: Vec::new(),
        derp_region: None,
        cap: Default::default(),
        cap_map: Default::default(),
        peerapi_port: None,
        peerapi_dns_proxy: false,
        is_wireguard_only: false,
        exit_node_dns_resolvers: Vec::new(),
        peer_relay: false,
        ssh_host_keys: Vec::new(),
        service_vips: Default::default(),
        unsigned_peer_api_only: false,
        unsigned_wire_caps: vec![],
    }
}

/// A `StateUpdate` carrying nothing but a `Full` peer set — the netmap shape the live-actor test
/// publishes on the bus.
pub(crate) fn netmap_with_peers(peers: Vec<Node>) -> ts_control::StateUpdate {
    ts_control::StateUpdate {
        session_handle: None,
        seq: 0,
        keep_alive: false,
        new_map_session: false,
        derp: None,
        node: None,
        peer_update: Some(ts_control::PeerUpdate::Full(peers)),
        peer_patches: Vec::new(),
        user_profiles: Vec::new(),
        ping: None,
        packetfilter: None,
        cap_grants: None,
        pop_browser_url: None,
        dial_plan: None,
        dns_config: None,
        online_change: Default::default(),
        peer_seen_change: Default::default(),
        control_time: None,
        health: None,
        display_messages: Default::default(),
        packetfilter_overflow: false,
        cap_grants_overflow: false,
        ..Default::default()
    }
}

/// Poll a live [`PeerTracker`] until it holds exactly `want` peers, bounded by a timeout so a
/// broken wiring fails the test instead of hanging the suite.
pub(crate) async fn await_peer_count(tracker: &ActorRef<PeerTracker>, want: usize) -> Vec<Node> {
    let settled = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let peers = tracker.ask(AllPeers).await.expect("peer tracker is alive");
            if peers.len() == want {
                return peers;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await;
    settled.unwrap_or_else(|_| panic!("peer tracker never settled at {want} peer(s)"))
}

/// Control omits `Peers` when a node may see no peers (`omitempty`), so a netmap carrying the
/// self node and no peer set is that node's complete initial state. Peer queries made before it
/// (status, lookups) must be answered — empty — instead of waiting forever for a peer set.
#[tokio::test]
async fn self_only_netmap_answers_pending_status() {
    use crate::actor::Spawn as _;

    let env = test_env();
    let tracker = PeerTracker::spawn(env.clone());
    let pending = tokio::spawn({
        let tracker = tracker.clone();
        async move { tracker.ask(GetStatus).await }
    });
    // The status query is parked until control's first netmap.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(!pending.is_finished());

    let mut update = netmap_with_peers(vec![]);
    update.peer_update = None;
    update.node = Some(peer_node("self", [9u8; 32]));
    env.publish(Arc::new(update)).await.expect("publish netmap");

    let status = tokio::time::timeout(std::time::Duration::from_secs(5), pending)
        .await
        .expect("status query still waiting after a self-only netmap")
        .unwrap()
        .expect("peer tracker is alive");
    assert!(status.is_empty());
}

/// A `Patch` for a peer already in the netmap merges only the fields it carries — here new UDP
/// endpoints and a new home DERP — leaving the rest of the node intact. This is the fix for
/// dropped `peers_changed_patch`: without it the netmap keeps stale endpoints and the peer can
/// never re-handshake after it moves.
#[tokio::test]
async fn patch_merges_endpoints_and_derp_into_existing_peer() {
    let mut tracker = PeerTracker::for_test(test_env());

    // Seed a peer (id == 1, per `peer_node`) with no endpoints / no DERP.
    let peer = peer_node("mover", [1u8; 32]);
    tracker.apply_peer_update(
        &ts_control::PeerUpdate::Full(vec![peer.clone()]),
        local_now(),
    );
    let (_pid, before) = tracker.peer_db.get(&(1 as ts_control::NodeId)).unwrap();
    assert!(before.underlay_addresses.is_empty());
    assert!(before.derp_region.is_none());

    // Patch in fresh reachability (the idle-peer-reconnect case).
    let new_ep: std::net::SocketAddr = "203.0.113.7:41641".parse().unwrap();
    let patch = ts_control::PeerChange {
        id: 1,
        derp_region: Some(ts_derp::RegionId(core::num::NonZeroU32::new(5).unwrap())),
        cap: None,
        cap_map: None,
        underlay_addresses: Some(vec![new_ep]),
        node_key: None,
        disco_key: None,
        node_key_expiry: None,
        online: None,
        last_seen: None,
    };
    let (upserts, deletions) =
        tracker.apply_peer_patches(std::slice::from_ref(&patch), local_now());

    assert_eq!(upserts.len(), 1);
    assert_eq!(deletions.len(), 0);
    // Same peer, now carrying the patched endpoint + DERP; node key untouched.
    assert_eq!(tracker.peer_db.peers().len(), 1);
    let (_pid, after) = tracker.peer_db.get(&(1 as ts_control::NodeId)).unwrap();
    assert_eq!(after.underlay_addresses, vec![new_ep]);
    assert_eq!(
        after.derp_region,
        Some(ts_derp::RegionId(core::num::NonZeroU32::new(5).unwrap()))
    );
    assert_eq!(after.node_key, peer.node_key);
}

/// Regression for `tsr-5u0`: when a whole-node set (`Delta`/`Full`) and a patch co-occur in one
/// response, the patch is applied *on top of* the node the set just upserted — mirroring the
/// handler's apply-order (peer set first, then `peer_patches`). Before the fix the patch shared
/// the single `peer_update` slot and the co-occurring set silently dropped it, so a peer brought
/// in by the delta kept stale (empty) reachability.
#[tokio::test]
async fn patch_applies_on_top_of_co_occurring_delta() {
    let mut tracker = PeerTracker::for_test(test_env());

    // The whole-node delta upserts a brand-new peer (id == 1) with no reachability.
    let peer = peer_node("mover", [1u8; 32]);
    let (set_upserts, _) = tracker.apply_peer_update(
        &ts_control::PeerUpdate::Delta {
            upsert: vec![peer.clone()],
            remove: vec![],
        },
        local_now(),
    );
    assert_eq!(set_upserts.len(), 1, "delta upserts the new peer");

    // The patch from the SAME response then sets that peer's endpoints + DERP. This is exactly
    // the consumer order the handler runs (apply_peer_update then apply_peer_patches).
    let new_ep: std::net::SocketAddr = "203.0.113.7:41641".parse().unwrap();
    let patch = ts_control::PeerChange {
        id: 1,
        derp_region: Some(ts_derp::RegionId(core::num::NonZeroU32::new(7).unwrap())),
        cap: None,
        cap_map: None,
        underlay_addresses: Some(vec![new_ep]),
        node_key: None,
        disco_key: None,
        node_key_expiry: None,
        online: None,
        last_seen: None,
    };
    let (patch_upserts, patch_deletions) =
        tracker.apply_peer_patches(std::slice::from_ref(&patch), local_now());

    assert_eq!(
        patch_upserts.len(),
        1,
        "patch re-upserts the just-added peer"
    );
    assert_eq!(patch_deletions.len(), 0);
    // The peer added by the delta now carries the patched reachability — the patch was NOT lost.
    let (_pid, after) = tracker.peer_db.get(&(1 as ts_control::NodeId)).unwrap();
    assert_eq!(after.underlay_addresses, vec![new_ep]);
    assert_eq!(
        after.derp_region,
        Some(ts_derp::RegionId(core::num::NonZeroU32::new(7).unwrap()))
    );
}

/// The node attribute by which control switches this node off the incremental netmap path
/// (Go `tailcfg/nodecap`'s `DisableDeltaUpdates`).
const DISABLE_DELTA_UPDATES: &str = "disable-delta-updates";

/// A second peer, distinct from `peer_node`'s single node in every indexed field: control node
/// id, stable id, node key and tailnet addresses. Used as the peer NO patch names, so a test can
/// tell "only the patched node was installed" from "the whole netmap was installed".
fn other_peer_node(stable_id: &str) -> Node {
    let mut node = peer_node(stable_id, [2u8; 32]);
    node.id = 2;
    node.addresses = vec![
        "100.64.0.2/32".parse().unwrap(),
        "fd7a:115c:a1e0::2/128".parse().unwrap(),
    ];
    node.tailnet_address = TailnetAddress {
        ipv4: "100.64.0.2/32".parse().unwrap(),
        ipv6: "fd7a:115c:a1e0::2/128".parse().unwrap(),
    };
    node
}

/// A self node carrying `attrs` in its capability map — the channel control uses to set node
/// attributes, and the one `Node::delta_updates_disabled` reads.
fn self_node_with(attrs: &[&str]) -> Node {
    let mut node = peer_node("self", [9u8; 32]);
    for attr in attrs {
        node.cap_map.insert((*attr).to_string(), vec![]);
    }
    node
}

/// A reachability patch (new UDP endpoint) for the peer with control node id `id`.
fn endpoint_patch(
    id: ts_control::NodeId,
    endpoint: std::net::SocketAddr,
) -> ts_control::PeerChange {
    ts_control::PeerChange {
        id,
        derp_region: None,
        cap: None,
        cap_map: None,
        underlay_addresses: Some(vec![endpoint]),
        node_key: None,
        disco_key: None,
        node_key_expiry: None,
        online: None,
        last_seen: None,
    }
}

/// The positive assertion the escape hatch is measured against: with `disable-delta-updates`
/// ABSENT the patch path is exactly what it was — the patched peer is re-installed and reported,
/// and a peer no patch names is left alone. This is the default and the overwhelmingly common
/// case, so it is the one that must not move.
#[tokio::test]
async fn a_patch_without_the_attribute_installs_only_the_patched_peer() {
    let mut tracker = PeerTracker::for_test(test_env());
    tracker.apply_peer_update(
        &ts_control::PeerUpdate::Full(vec![peer_node("a", [1u8; 32]), other_peer_node("b")]),
        local_now(),
    );
    // A self node with no attributes at all: control has said nothing about delta updates.
    tracker.self_node = Some(self_node_with(&[]));

    let new_ep: std::net::SocketAddr = "203.0.113.7:41641".parse().unwrap();
    let patch = endpoint_patch(1, new_ep);
    let (upserts, deletions) =
        tracker.apply_peer_patch_set(std::slice::from_ref(&patch), local_now());

    assert!(deletions.is_empty());
    assert_eq!(
        upserts.len(),
        1,
        "the incremental path installs the patch's mutation, not the whole netmap"
    );
    let (patched_id, patched) = tracker.peer_db.get(&(1 as ts_control::NodeId)).unwrap();
    assert_eq!(patched.underlay_addresses, vec![new_ep]);
    assert!(upserts.contains(&patched_id));
    let (unpatched_id, unpatched) = tracker.peer_db.get(&(2 as ts_control::NodeId)).unwrap();
    assert!(
        unpatched.underlay_addresses.is_empty(),
        "a peer no patch names keeps its own reachability"
    );
    assert!(
        !upserts.contains(&unpatched_id),
        "and is not reported as installed by the delta path"
    );
}

/// Control's escape hatch: with `disable-delta-updates` set, a response carrying ONLY
/// `PeersChangedPatch` is still applied — as a full netmap update. The attribute declines the
/// incremental arm, exactly as Go's `tryHandleIncrementally` returning `false` does; it neither
/// rejects the response nor drops the patches, so asserting the patch is *ignored* here would
/// pin the opposite of upstream's behaviour.
#[tokio::test]
async fn disable_delta_updates_applies_a_patch_only_response_as_a_full_update() {
    let mut tracker = PeerTracker::for_test(test_env());
    tracker.apply_peer_update(
        &ts_control::PeerUpdate::Full(vec![peer_node("a", [1u8; 32]), other_peer_node("b")]),
        local_now(),
    );
    tracker.self_node = Some(self_node_with(&[DISABLE_DELTA_UPDATES]));

    let new_ep: std::net::SocketAddr = "203.0.113.7:41641".parse().unwrap();
    let patch = endpoint_patch(1, new_ep);
    let (upserts, deletions) =
        tracker.apply_peer_patch_set(std::slice::from_ref(&patch), local_now());

    assert!(deletions.is_empty(), "the fall-back never drops a peer");
    // Applied, not dropped: the patched field is in the netmap.
    let (patched_id, patched) = tracker.peer_db.get(&(1 as ts_control::NodeId)).unwrap();
    assert_eq!(
        patched.underlay_addresses,
        vec![new_ep],
        "the patch is still applied under the attribute"
    );
    // And applied as a FULL update: every retained peer is re-installed and reported, not just
    // the one the patch named.
    assert_eq!(tracker.peer_db.peers().len(), 2, "no peer is evicted");
    let (unpatched_id, unpatched) = tracker.peer_db.get(&(2 as ts_control::NodeId)).unwrap();
    assert_eq!(
        upserts,
        HashSet::from_iter([patched_id, unpatched_id]),
        "the full arm installs the whole netmap, not the patch's mutation"
    );
    assert!(
        unpatched.underlay_addresses.is_empty(),
        "re-installing a peer no patch named does not invent state for it"
    );
}

/// Under the attribute the `Peers*`-then-patch order the module documents is unchanged: the
/// whole-node set is applied first (by the caller) and the patch lands on top of the node that
/// set just upserted, rather than the patch being overwritten by the netmap re-install.
#[tokio::test]
async fn disable_delta_updates_keeps_the_peer_set_then_patch_ordering() {
    let mut tracker = PeerTracker::for_test(test_env());
    tracker.self_node = Some(self_node_with(&[DISABLE_DELTA_UPDATES]));

    // The whole-node delta from this response brings in a peer with no reachability...
    tracker.apply_peer_update(
        &ts_control::PeerUpdate::Delta {
            upsert: vec![peer_node("mover", [1u8; 32])],
            remove: vec![],
        },
        local_now(),
    );

    // ...and the patch from the SAME response then sets its endpoints, second.
    let new_ep: std::net::SocketAddr = "203.0.113.7:41641".parse().unwrap();
    let patch = endpoint_patch(1, new_ep);
    let (upserts, _deletions) =
        tracker.apply_peer_patch_set(std::slice::from_ref(&patch), local_now());

    assert_eq!(upserts.len(), 1, "one peer in the netmap, so one installed");
    let (_pid, after) = tracker.peer_db.get(&(1 as ts_control::NodeId)).unwrap();
    assert_eq!(
        after.underlay_addresses,
        vec![new_ep],
        "the patch is applied on top of the peer set, not lost to the re-install"
    );
}

/// End-to-end through the LIVE actor, which is the only thing that proves the read is wired to
/// the right node and the right response: control grants `disable-delta-updates` on the self
/// node of the very response that carries the patches, and the patches must still land. A
/// self-node attribute read from the wrong place (or one response late) would silently leave
/// this node on the incremental path control just asked it to leave.
#[tokio::test]
async fn disable_delta_updates_takes_effect_on_the_response_that_grants_it() {
    use crate::actor::Spawn as _;

    let env = test_env();
    let tracker = PeerTracker::spawn(env.clone());

    // Await one reply first so `on_start` (which subscribes the actor to the bus) has run.
    assert!(
        tracker
            .ask(AllPeers)
            .await
            .expect("peer tracker started")
            .is_empty()
    );

    env.publish(Arc::new(netmap_with_peers(vec![
        peer_node("a", [1u8; 32]),
        other_peer_node("b"),
    ])))
    .await
    .expect("publish netmap");
    await_peer_count(&tracker, 2).await;

    // One response: the self node granting the attribute, and nothing but `PeersChangedPatch`.
    let new_ep: std::net::SocketAddr = "203.0.113.7:41641".parse().unwrap();
    env.publish(Arc::new(ts_control::StateUpdate {
        node: Some(self_node_with(&[DISABLE_DELTA_UPDATES])),
        peer_update: None,
        peer_patches: vec![endpoint_patch(1, new_ep)],
        ..netmap_with_peers(Vec::new())
    }))
    .await
    .expect("publish the patch-only response");

    let settled = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let peers = tracker.ask(AllPeers).await.expect("peer tracker is alive");
            if peers.iter().any(|p| p.underlay_addresses == vec![new_ep]) {
                return peers;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await;
    let peers = settled.expect("the patch-only response is applied under the attribute");
    assert_eq!(peers.len(), 2, "the fall-back to full evicts nobody");
}

/// The node attribute by which control tells this node to stop heartbeating its peers (Go
/// `tailcfg/nodecap`'s `SilentDisco`).
const SILENT_DISCO: &str = "silent-disco";

/// A stand-in for the `Arc<PeerState>` subscribers (`DirectManager` among them) that records the
/// `silent_disco` flag of every snapshot the tracker publishes, so a test can read what the
/// direct manager would have been handed without standing up the socket, the dataplane and the
/// DERP mesh behind it.
struct SilentDiscoTap {
    seen: Arc<std::sync::Mutex<Vec<bool>>>,
}
impl Actor for SilentDiscoTap {
    type Args = Arc<std::sync::Mutex<Vec<bool>>>;
    type Error = Error;
    async fn on_start(seen: Self::Args, _s: ActorRef<Self>) -> Result<Self, Self::Error> {
        Ok(Self { seen })
    }
}
impl Message<Arc<PeerState>> for SilentDiscoTap {
    type Reply = ();
    async fn handle(&mut self, m: Arc<PeerState>, _c: &mut Context<Self, Self::Reply>) {
        self.seen.lock().expect("tap mutex").push(m.silent_disco);
    }
}

/// End to end through the live tracker and the bus: control's `silent-disco` attribute on the
/// **self** node rides the published peer snapshot, which is how it reaches
/// `DirectManager` and, from there, the magicsock. Granting and withdrawing both land, and the
/// attribute is read off the self node of the very response that carried it — the same timing
/// `disable-delta-updates` has.
#[tokio::test]
async fn silent_disco_rides_the_published_peer_snapshot() {
    use crate::actor::Spawn as _;

    let env = test_env();
    let tracker = PeerTracker::spawn(env.clone());
    let seen: Arc<std::sync::Mutex<Vec<bool>>> = Default::default();
    let tap = SilentDiscoTap::spawn(seen.clone());
    env.subscribe::<Arc<PeerState>>(&tap)
        .await
        .expect("subscribe the tap");

    // Await one reply so the tracker's `on_start` (which subscribes it to the bus) has run.
    assert!(
        tracker
            .ask(AllPeers)
            .await
            .expect("peer tracker started")
            .is_empty()
    );

    // A netmap whose self node carries the attribute.
    env.publish(Arc::new(ts_control::StateUpdate {
        node: Some(self_node_with(&[SILENT_DISCO])),
        ..netmap_with_peers(vec![peer_node("a", [1u8; 32])])
    }))
    .await
    .expect("publish the granting netmap");
    await_peer_count(&tracker, 1).await;

    let granted = await_tap(&seen, 1).await;
    assert_eq!(
        granted.last(),
        Some(&true),
        "the attribute on the self node must reach the peer snapshot the direct manager reads"
    );

    // Control withdraws it on the next netmap: the flag has to come back down, because
    // magicsock's setter is live and would otherwise leave the node silent forever.
    env.publish(Arc::new(ts_control::StateUpdate {
        node: Some(self_node_with(&[])),
        ..netmap_with_peers(vec![peer_node("a", [1u8; 32])])
    }))
    .await
    .expect("publish the withdrawing netmap");

    let withdrawn = await_tap(&seen, granted.len() + 1).await;
    assert_eq!(
        withdrawn.last(),
        Some(&false),
        "withdrawing the attribute must publish the node back onto the heartbeat cadence"
    );
}

/// Wait for the tap to have recorded at least `want` snapshots, returning them.
async fn await_tap(seen: &Arc<std::sync::Mutex<Vec<bool>>>, want: usize) -> Vec<bool> {
    for _ in 0..1000 {
        {
            let got = seen.lock().expect("tap mutex");
            if got.len() >= want {
                return got.clone();
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    panic!("the tap never saw {want} published peer snapshot(s)");
}

/// A `Patch` whose node id is not in the current netmap is ignored (the wire contract: a patch
/// never creates a node). No upsert, no deletion, peer set unchanged.
#[tokio::test]
async fn patch_for_unknown_node_is_ignored() {
    let mut tracker = PeerTracker::for_test(test_env());
    let known = peer_node("known", [1u8; 32]); // id == 1
    tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![known]), local_now());

    let patch = ts_control::PeerChange {
        id: 999, // not in the netmap
        derp_region: None,
        cap: None,
        cap_map: None,
        underlay_addresses: Some(vec!["198.51.100.9:1".parse().unwrap()]),
        node_key: None,
        disco_key: None,
        node_key_expiry: None,
        online: None,
        last_seen: None,
    };
    let (upserts, deletions) =
        tracker.apply_peer_patches(std::slice::from_ref(&patch), local_now());

    assert_eq!(upserts.len(), 0);
    assert_eq!(deletions.len(), 0);
    assert_eq!(tracker.peer_db.peers().len(), 1);
    assert!(tracker.peer_db.get(&(999 as ts_control::NodeId)).is_none());
}

/// An expiry-only `Patch` updates `node_key_expiry` on the matching peer (Go
/// `PeerChange.KeyExpiry`), rather than being silently dropped until the next full resync.
#[tokio::test]
async fn patch_updates_node_key_expiry() {
    let mut tracker = PeerTracker::for_test(test_env());
    let peer = peer_node("expiring", [1u8; 32]); // id == 1, node_key_expiry: None
    tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![peer]), local_now());

    let expiry = "2027-01-01T00:00:00Z"
        .parse::<chrono::DateTime<chrono::Utc>>()
        .unwrap();
    let patch = ts_control::PeerChange {
        id: 1,
        derp_region: None,
        cap: None,
        cap_map: None,
        underlay_addresses: None,
        node_key: None,
        disco_key: None,
        node_key_expiry: Some(expiry),
        online: None,
        last_seen: None,
    };
    tracker.apply_peer_patches(std::slice::from_ref(&patch), local_now());

    let (_pid, after) = tracker.peer_db.get(&(1 as ts_control::NodeId)).unwrap();
    assert_eq!(after.node_key_expiry, Some(expiry));
}

/// Channel B: a `PeerChange.online` patch flips a peer's online state without a full node.
#[tokio::test]
async fn patch_updates_online() {
    let mut tracker = PeerTracker::for_test(test_env());
    let peer = peer_node("p", [1u8; 32]); // id == 1, online: None
    tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![peer]), local_now());
    assert_eq!(
        tracker
            .peer_db
            .get(&(1 as ts_control::NodeId))
            .unwrap()
            .1
            .online,
        None
    );

    let mut patch = ts_control::PeerChange {
        id: 1,
        derp_region: None,
        cap: None,
        cap_map: None,
        underlay_addresses: None,
        node_key: None,
        disco_key: None,
        node_key_expiry: None,
        online: Some(true),
        last_seen: None,
    };
    tracker.apply_peer_patches(std::slice::from_ref(&patch), local_now());
    assert_eq!(
        tracker
            .peer_db
            .get(&(1 as ts_control::NodeId))
            .unwrap()
            .1
            .online,
        Some(true),
        "PeerChange.online=Some(true) marks the peer online"
    );

    // A subsequent patch flips it offline.
    patch.online = Some(false);
    tracker.apply_peer_patches(std::slice::from_ref(&patch), local_now());
    assert_eq!(
        tracker
            .peer_db
            .get(&(1 as ts_control::NodeId))
            .unwrap()
            .1
            .online,
        Some(false)
    );
}

/// Channel C/D (Go `map.go:updatePeersStateFromResponse`): `online_change` is the sole driver of
/// `online`; `peer_seen_change` is the sole driver of `last_seen` (true ⇒ now, false ⇒ cleared)
/// and must NEVER touch `online`. Both apply to a peer already in the netmap and ignore unknown
/// ids. This pins the fix for the prior bug where channel D wrote `online=false` (conflating
/// "not seen recently" with "offline" — distinct signals in Go).
#[tokio::test]
async fn liveness_change_maps_apply_online() {
    let mut tracker = PeerTracker::for_test(test_env());
    let peer = peer_node("p", [1u8; 32]); // id == 1
    tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![peer]), local_now());
    // A fixed timestamp (chrono is built without its `clock` feature, so no `Utc::now()`).
    let now = chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap();

    // Channel C: online_change sets online=true.
    let mut online_change = std::collections::BTreeMap::new();
    online_change.insert(1 as ts_control::NodeId, true);
    online_change.insert(999 as ts_control::NodeId, true); // unknown id — ignored
    let changed = tracker.apply_liveness_changes(&online_change, &Default::default(), now);
    assert_eq!(changed, (true, false));
    assert_eq!(
        tracker
            .peer_db
            .get(&(1 as ts_control::NodeId))
            .unwrap()
            .1
            .online,
        Some(true)
    );

    // Channel D: peer_seen_change=true sets last_seen=now and leaves online UNTOUCHED.
    let mut seen_true = std::collections::BTreeMap::new();
    seen_true.insert(1 as ts_control::NodeId, true);
    let changed = tracker.apply_liveness_changes(&Default::default(), &seen_true, now);
    assert_eq!(changed, (false, true));
    {
        let (_id, node) = tracker.peer_db.get(&(1 as ts_control::NodeId)).unwrap();
        assert_eq!(
            node.last_seen,
            Some(now),
            "peer_seen_change=true sets last_seen=now"
        );
        assert_eq!(
            node.online,
            Some(true),
            "channel D must NOT touch online (still true from channel C)"
        );
    }

    // Channel D: peer_seen_change=false clears last_seen, still leaving online untouched.
    let mut seen_false = std::collections::BTreeMap::new();
    seen_false.insert(1 as ts_control::NodeId, false);
    let changed = tracker.apply_liveness_changes(&Default::default(), &seen_false, now);
    assert_eq!(changed, (false, true));
    {
        let (_id, node) = tracker.peer_db.get(&(1 as ts_control::NodeId)).unwrap();
        assert_eq!(
            node.last_seen, None,
            "peer_seen_change=false clears last_seen"
        );
        assert_eq!(node.online, Some(true), "channel D must NOT mark offline");
    }
    assert_eq!(
        tracker.peer_db.peers().len(),
        1,
        "the node is retained, not removed"
    );

    // No-op when nothing matches / changes.
    assert_eq!(
        tracker.apply_liveness_changes(&Default::default(), &Default::default(), now),
        (false, false)
    );
}

/// A node's `user_id` joins against the accumulated UserProfiles table to resolve the owning
/// user's profile in `WhoIs.user_profile`. With no matching profile, it is `None` (the
/// pre-existing behavior); once a profile arrives, the same node resolves to it. This
/// proves the accumulate-then-join path the netmap handler builds.
fn profile(id: ts_control::UserId, login: &str) -> ts_control::UserProfile {
    ts_control::UserProfile {
        id,
        login_name: login.to_string(),
        display_name: None,
        groups: Vec::new(),
    }
}

#[tokio::test]
async fn whois_resolves_user_from_accumulated_profiles() {
    let mut tracker = PeerTracker::for_test(test_env());

    // A peer owned by user id 42 at 100.64.0.1 (the peer_node fixture's address).
    let mut peer = peer_node("p", [7u8; 32]);
    peer.user_id = 42;
    tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![peer]), local_now());
    let addr = "100.64.0.1:0".parse().unwrap();

    // No profile yet: the node resolves but its owner is unknown.
    let who = tracker.whois_opt(addr).expect("peer is known");
    assert_eq!(who.user_profile, None);
    assert_eq!(who.user(), None);

    // Profile for a DIFFERENT user must not match.
    tracker
        .user_profiles
        .insert(7, profile(7, "someone-else@example.com"));
    assert_eq!(tracker.whois_opt(addr).unwrap().user(), None);

    // The owning user's profile arrives (as the netmap handler would accumulate it): now the
    // login resolves.
    tracker
        .user_profiles
        .insert(42, profile(42, "alice@example.com"));
    assert_eq!(
        tracker.whois_opt(addr).unwrap().user(),
        Some("alice@example.com".to_string())
    );
}

/// The whole carry, end to end: a real `MapResponse` body — the JSON control writes on the map
/// poll — decoded by the production wire types and the production `From` impls, accumulated by
/// the production profile merge, and read back out of `whois`.
///
/// `Groups` is why `WhoIs` carries the profile rather than one display label: it is the only
/// attribute of an owning user that a node cannot re-derive from anything else in the netmap,
/// so an embedder authorising an inbound connection on group membership has no other source
/// for it. Every hop here is production code; the only thing the test assembles is the
/// `StateUpdate` struct itself (`ts_control`'s frame decode is not public, and its own tests
/// pin the body-to-`StateUpdate` half).
fn state_update_from_body(body: &str) -> ts_control::StateUpdate {
    let wire: ts_control_serde::MapResponse<'_> =
        serde_json::from_str(body).expect("a real MapResponse body decodes");
    let peers = wire
        .peers
        .as_ref()
        .expect("the fixture carries a full peer set")
        .iter()
        .map(ts_control::Node::from)
        .collect();
    ts_control::StateUpdate {
        user_profiles: wire
            .user_profiles
            .iter()
            .map(ts_control::UserProfile::from)
            .collect(),
        ..netmap_with_peers(peers)
    }
}

/// The body control sends for a tailnet with one peer owned by user 42, whose profile carries
/// `Groups`. `groups` is spliced in so the present and absent cases share one fixture.
fn netmap_body_with_profile_groups(groups: &str) -> String {
    format!(
        r#"{{
            "MapSessionHandle": "sess-1",
            "Seq": 9,
            "Peers": [{{
                "ID": 2,
                "StableID": "peer-2",
                "Key": "nodekey:a57413f6734a12fa6f50e600891517deef4d324ea63de8915da511550a20a23f",
                "Name": "peer.example.ts.net.",
                "Addresses": ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"],
                "User": 42
            }}],
            "UserProfiles": [{{
                "ID": 42,
                "LoginName": "alice@example.com",
                "DisplayName": "Alice Smith"{groups}
            }}]
        }}"#
    )
}

#[tokio::test]
async fn whois_carries_user_groups_from_a_real_map_response() {
    let mut tracker = PeerTracker::for_test(test_env());
    let update = state_update_from_body(&netmap_body_with_profile_groups(
        r#", "Groups": ["engineering@example.com", "group:eng"]"#,
    ));

    tracker.accumulate_user_profiles(&update.user_profiles);
    tracker.apply_peer_update(
        update.peer_update.as_ref().expect("a full peer set"),
        local_now(),
    );

    let who = tracker
        .whois_opt("100.64.0.1:0".parse().unwrap())
        .expect("the peer owns that address");

    let profile = who.user_profile.as_ref().expect("user 42's profile");
    assert_eq!(profile.id, 42);
    assert_eq!(profile.login_name, "alice@example.com");
    assert_eq!(profile.display_name.as_deref(), Some("Alice Smith"));
    assert_eq!(
        who.user_groups(),
        ["engineering@example.com", "group:eng"],
        "the groups control reported reach the embedder in the order control sent them"
    );
    // The flattened label the pre-widening `WhoIs.user` field carried is unchanged.
    assert_eq!(who.user(), Some("alice@example.com".to_string()));
}

/// The absent case, which is what every control server that does not send the field looks
/// like: no `Groups` key at all. That must yield a profile with an EMPTY group list — never a
/// missing profile, and never a failed decode that would drop the owner identity entirely.
#[tokio::test]
async fn a_map_response_without_groups_yields_an_empty_group_list() {
    let mut tracker = PeerTracker::for_test(test_env());
    let update = state_update_from_body(&netmap_body_with_profile_groups(""));

    tracker.accumulate_user_profiles(&update.user_profiles);
    tracker.apply_peer_update(
        update.peer_update.as_ref().expect("a full peer set"),
        local_now(),
    );

    let who = tracker
        .whois_opt("100.64.0.1:0".parse().unwrap())
        .expect("the peer owns that address");

    assert!(
        who.user_profile.is_some(),
        "an omitted Groups must not cost us the profile"
    );
    assert_eq!(who.user(), Some("alice@example.com".to_string()));
    assert!(who.user_groups().is_empty());
}

/// Control sends profiles incrementally, so a later response restating user 42 replaces the
/// held copy wholesale — including a group list that SHRANK. A membership control has revoked
/// must stop being reported, or an embedder authorising on it keeps honouring it forever.
#[tokio::test]
async fn a_restated_profile_replaces_the_held_group_list() {
    let mut tracker = PeerTracker::for_test(test_env());
    let first = state_update_from_body(&netmap_body_with_profile_groups(
        r#", "Groups": ["group:eng", "group:oncall"]"#,
    ));
    tracker.accumulate_user_profiles(&first.user_profiles);
    tracker.apply_peer_update(
        first.peer_update.as_ref().expect("a full peer set"),
        local_now(),
    );

    let second = state_update_from_body(&netmap_body_with_profile_groups(
        r#", "Groups": ["group:eng"]"#,
    ));
    tracker.accumulate_user_profiles(&second.user_profiles);

    let who = tracker
        .whois_opt("100.64.0.1:0".parse().unwrap())
        .expect("the peer owns that address");
    assert_eq!(who.user_groups(), ["group:eng"]);
}

/// `UserProfile::best_label` prefers the login name, falling back to display name, else `None`.
#[test]
fn user_profile_best_label_prefers_login() {
    assert_eq!(
        profile(1, "alice@example.com").best_label(),
        Some("alice@example.com".to_string())
    );
    let display_only = ts_control::UserProfile {
        id: 2,
        login_name: String::new(),
        display_name: Some("Bob".to_string()),
        groups: Vec::new(),
    };
    assert_eq!(display_only.best_label(), Some("Bob".to_string()));
    let empty = ts_control::UserProfile {
        id: 3,
        login_name: String::new(),
        display_name: None,
        groups: Vec::new(),
    };
    assert_eq!(empty.best_label(), None);
}

#[tokio::test]
async fn h05_peer_tracker_rejects_non_canonical_and_low_order_disco_keys() {
    let mut tracker = PeerTracker::for_test(test_env());
    let mut n = peer_node("canon-dk", [11u8; 32]);
    let mut non_canon = ts_keys::DiscoPrivateKey::random().public_key().to_bytes();
    non_canon[31] |= 0x80;
    n.disco_key = Some(DiscoPublicKey::from(non_canon));
    tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![n.clone()]), local_now());
    let (peer_id, stored) = tracker
        .peer_db
        .get(&n.node_key)
        .expect("signed peer stored");
    assert!(
        stored.disco_key.is_none(),
        "non-canonical control disco_key must be rejected"
    );

    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    assert!(
        !tracker.learn_disco_key(peer_id, DiscoPublicKey::from(p)),
        "TSMP learn_disco_key must reject >= 2^255 - 19 encoding"
    );
    assert!(
        !tracker.learn_disco_key(peer_id, DiscoPublicKey::from([0u8; 32])),
        "TSMP learn_disco_key must reject low-order zero key"
    );
}

#[tokio::test]
async fn h09_unsigned_peer_api_only_never_shadows_signed_peer_or_dns() {
    let mut tracker = PeerTracker::for_test(test_env());
    let signed = peer_node("victim", [21u8; 32]);
    let mut spoof = signed.clone();
    spoof.id = 2;
    spoof.stable_id = StableNodeId("spoof-unsigned".to_string());
    spoof.unsigned_peer_api_only = true;
    tracker.apply_peer_update(
        &ts_control::PeerUpdate::Full(vec![signed.clone(), spoof]),
        local_now(),
    );

    let db = &tracker.peer_db;
    let (_, by_nk) = db.get(&signed.node_key).expect("signed node_key lookup");
    assert_eq!(by_nk.id, signed.id);
    assert!(!by_nk.unsigned_peer_api_only);
    let signed_v4 = IpAddr::V4(signed.tailnet_address.ipv4.addr());
    let (_, by_ip) = db.get(&signed_v4).expect("signed ipv4 lookup");
    assert_eq!(by_ip.id, signed.id);
    let (_, by_name) = db.get(&"victim").expect("signed hostname lookup");
    assert_eq!(by_name.id, signed.id);

    // Unsigned-only peer alone must not enter PeerDb unique indices (so DnsView/routing skip it).
    let mut tracker2 = PeerTracker::for_test(test_env());
    let mut only_unsigned = peer_node("ghost", [22u8; 32]);
    only_unsigned.unsigned_peer_api_only = true;
    tracker2.apply_peer_update(
        &ts_control::PeerUpdate::Full(vec![only_unsigned.clone()]),
        local_now(),
    );
    assert!(tracker2.peer_db.get(&only_unsigned.node_key).is_none());
    let ghost_v4 = IpAddr::V4(only_unsigned.tailnet_address.ipv4.addr());
    assert!(tracker2.peer_db.get(&ghost_v4).is_none());
    assert!(tracker2.peer_db.get(&"ghost").is_none());
}

#[tokio::test]
async fn m05_live_to_expired_rehomes_unique_indices_and_clears_routes() {
    let mut db = PeerDb::default();
    let mut live_a = peer_node("shared-host", [31u8; 32]);
    live_a.id = 100;
    live_a.stable_id = StableNodeId("a-live".to_string());
    live_a.disco_key = Some(DiscoPublicKey::from([41u8; 32]));
    live_a.accepted_routes = vec!["10.55.0.0/24".parse().unwrap()];

    let mut live_b = live_a.clone();
    live_b.stable_id = StableNodeId("b-live".to_string());

    let id_a = db.upsert(&live_a);
    let id_b = db.upsert(&live_b);
    db.set_inactive_disco_key(id_a, Some(DiscoPublicKey::from([42u8; 32])));
    assert_eq!(db.get(&live_a.node_key).map(|(id, _)| id), Some(id_a));

    // A initially wins by symmetric `stable_id` tie-break (`"a-live" < "b-live"`); updating and
    // expiring A must re-home all unique indices to live sibling B, and remove A from `route_idx`
    // and `inactive_disco`.
    live_a.hostname = "shared-host".to_string();
    live_a.accepted_routes.push("10.56.0.0/24".parse().unwrap());
    let id_a2 = db.upsert(&live_a);
    assert_eq!(id_a2, id_a);
    live_a.expired = true;
    db.upsert(&live_a);

    assert_eq!(db.get(&live_a.node_key).map(|(id, _)| id), Some(id_b));
    assert_eq!(db.get(&live_a.id).map(|(id, _)| id), Some(id_b));
    assert_eq!(
        db.get(&live_a.disco_key.unwrap()).map(|(id, _)| id),
        Some(id_b)
    );
    assert_eq!(db.get(&"shared-host").map(|(id, _)| id), Some(id_b));
    let ip_v4 = IpAddr::V4(live_a.tailnet_address.ipv4.addr());
    assert_eq!(db.get(&ip_v4).map(|(id, _)| id), Some(id_b));
    assert!(db.inactive_disco_key(id_a).is_none());
    let route_peers: Vec<_> = db
        .get_route("10.56.0.1/32".parse().unwrap())
        .map(|(id, _)| id)
        .collect();
    assert!(
        !route_peers.contains(&id_a),
        "expired peer must be removed from route_idx"
    );
}

#[tokio::test]
async fn m06_h10_live_to_live_rehome_and_from_cache_flag() {
    let mut db = PeerDb::default();
    let mut live_a = peer_node("dup-host", [51u8; 32]);
    live_a.id = 200;
    live_a.stable_id = StableNodeId("a-live-2".to_string());
    let mut live_b = live_a.clone();
    live_b.stable_id = StableNodeId("b-live-2".to_string());
    live_b.id = 201;
    live_b.node_key = ts_keys::NodeKeyPair::new().public;
    live_b.disco_key = Some(ts_keys::DiscoPrivateKey::random().public_key());
    let id_a = db.upsert(&live_a);
    let id_b = db.upsert(&live_b);
    assert_eq!(db.get(&"dup-host").map(|(id, _)| id), Some(id_a));

    // Mutating A's hostname while keeping A live must re-home `dup-host` back to live sibling B.
    let mut live_a_renamed = live_a.clone();
    live_a_renamed.hostname = "renamed-host".to_string();
    db.upsert(&live_a_renamed);
    assert_eq!(db.get(&"dup-host").map(|(id, _)| id), Some(id_b));
    assert_eq!(db.get(&"renamed-host").map(|(id, _)| id), Some(id_a));

    // Sibling promotion via `remove` rebuilds `ip_idx`, `name_idx`, `disco_idx`, and `route_idx`.
    let shared_nk = ts_keys::NodeKeyPair::new().public;
    let mut s1 = peer_node("sib-a", [71u8; 32]);
    s1.stable_id = StableNodeId("a-sib".to_string());
    s1.id = 301;
    s1.node_key = shared_nk;
    s1.disco_key = Some(ts_keys::DiscoPrivateKey::random().public_key());
    s1.tailnet_address.ipv4 = "100.64.0.41/32".parse().unwrap();
    s1.addresses = vec!["100.64.0.41/32".parse().unwrap()];
    s1.accepted_routes = vec!["10.77.0.0/24".parse().unwrap()];

    let mut s2 = peer_node("sib-b", [72u8; 32]);
    s2.stable_id = StableNodeId("b-sib".to_string());
    s2.id = 302;
    s2.node_key = shared_nk;
    s2.disco_key = Some(ts_keys::DiscoPrivateKey::random().public_key());
    s2.tailnet_address.ipv4 = "100.64.0.42/32".parse().unwrap();
    s2.addresses = vec!["100.64.0.42/32".parse().unwrap()];
    s2.accepted_routes = vec!["10.88.0.0/24".parse().unwrap()];

    let id_s1 = db.upsert(&s1);
    let id_s2 = db.upsert(&s2);
    assert!(db.is_tunnel_peer_owner(id_s1));
    assert!(!db.is_tunnel_peer_owner(id_s2));
    assert!(db.remove(&id_s1).is_some());
    assert!(db.is_tunnel_peer_owner(id_s2));
    assert_eq!(db.get(&"sib-b").map(|(id, _)| id), Some(id_s2));
    assert_eq!(
        db.get(&IpAddr::V4("100.64.0.42".parse().unwrap()))
            .map(|(id, _)| id),
        Some(id_s2)
    );
    assert!(
        db.get_route("10.88.0.1/32".parse().unwrap())
            .any(|(id, _)| id == id_s2)
    );
    // Foreign Tailscale CGNAT `/32` accepted_routes are rejected by `peer_route_allowed`.
    let vip_owners = crate::route_updater::compute_vip_owners(&db, db.local_tailnet());
    assert!(!crate::route_updater::peer_route_allowed(
        &db,
        &vip_owners,
        id_s2,
        &s2,
        "100.64.0.99/32".parse().unwrap(),
    ));

    // `[H-10]`: cached replay publishes `from_cache: true`, cleared once a live update arrives.
    use crate::actor::Spawn as _;
    struct FromCacheTap(Arc<std::sync::Mutex<Vec<bool>>>);
    impl Actor for FromCacheTap {
        type Args = Arc<std::sync::Mutex<Vec<bool>>>;
        type Error = Error;
        async fn on_start(s: Self::Args, _r: ActorRef<Self>) -> Result<Self, Self::Error> {
            Ok(Self(s))
        }
    }
    impl Message<Arc<PeerState>> for FromCacheTap {
        type Reply = ();
        async fn handle(&mut self, m: Arc<PeerState>, _c: &mut Context<Self, Self::Reply>) {
            self.0.lock().expect("tap").push(m.from_cache);
        }
    }
    let env = test_env();
    let seen: Arc<std::sync::Mutex<Vec<bool>>> = Default::default();
    let tap = FromCacheTap::spawn(seen.clone());
    let tracker = PeerTracker::spawn(env.clone());
    env.subscribe::<Arc<PeerState>>(&tap).await.unwrap();
    drop(tracker.ask(AllPeers).await.unwrap());
    env.publish(Arc::new(ts_control::StateUpdate {
        from_cache: true,
        peer_update: Some(ts_control::PeerUpdate::Full(vec![live_a.clone()])),
        ..Default::default()
    }))
    .await
    .unwrap();
    await_peer_count(&tracker, 1).await;
    env.publish(Arc::new(ts_control::StateUpdate {
        from_cache: false,
        peer_update: Some(ts_control::PeerUpdate::Full(vec![live_a])),
        ..Default::default()
    }))
    .await
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert_eq!(*seen.lock().unwrap(), vec![true, false]);
}

#[tokio::test]
async fn post_b654850_from_cache_survives_non_full_delta_and_new_session_clears_cached() {
    use crate::actor::Spawn as _;

    struct Tap(Arc<std::sync::Mutex<Vec<(bool, usize)>>>);
    impl Actor for Tap {
        type Args = Arc<std::sync::Mutex<Vec<(bool, usize)>>>;
        type Error = Error;
        async fn on_start(a: Self::Args, _s: ActorRef<Self>) -> Result<Self, Self::Error> {
            Ok(Self(a))
        }
    }
    impl Message<Arc<PeerState>> for Tap {
        type Reply = ();
        async fn handle(&mut self, m: Arc<PeerState>, _c: &mut Context<Self, Self::Reply>) {
            self.0
                .lock()
                .unwrap()
                .push((m.from_cache, m.peers.peers().len()));
        }
    }

    let env = test_env();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let tap = Tap::spawn(seen.clone());
    let tracker = PeerTracker::spawn(env.clone());
    env.subscribe::<Arc<PeerState>>(&tap).await.unwrap();
    drop(tracker.ask(AllPeers).await.unwrap());

    let cached_peer = peer_node("cached", [9u8; 32]);
    env.publish(Arc::new(ts_control::StateUpdate {
        from_cache: true,
        peer_update: Some(ts_control::PeerUpdate::Full(vec![cached_peer.clone()])),
        ..Default::default()
    }))
    .await
    .unwrap();
    await_peer_count(&tracker, 1).await;

    // A live non-Full delta must NOT promote cached peers to `from_cache = false`.
    let delta_peer = peer_node("delta", [10u8; 32]);
    env.publish(Arc::new(ts_control::StateUpdate {
        from_cache: false,
        peer_update: Some(ts_control::PeerUpdate::Delta {
            remove: Vec::new(),
            upsert: vec![delta_peer],
        }),
        ..Default::default()
    }))
    .await
    .unwrap();
    await_peer_count(&tracker, 2).await;

    // A live `new_map_session` without `Full` clears stale cached peers and marks live.
    env.publish(Arc::new(ts_control::StateUpdate {
        from_cache: false,
        new_map_session: true,
        ..Default::default()
    }))
    .await
    .unwrap();
    await_peer_count(&tracker, 0).await;
    let events = seen.lock().unwrap().clone();
    assert_eq!(events, vec![(true, 1), (true, 2), (false, 0)]);
}

#[test]
fn post_b654850_peer_db_cross_field_name_rehome_and_control_idx_tiers() {
    let mut db = PeerDb::default();
    let mut a = peer_node("host-a", [1u8; 32]);
    a.id = 77;
    a.tailnet = Some("ts.net".to_owned());
    let mut b = peer_node("host-a.ts.net", [2u8; 32]);
    b.id = 77;
    b.tailnet = None;
    let mut c_exp = peer_node("exp", [3u8; 32]);
    c_exp.id = 88;
    c_exp.expired = true;
    let mut d_uns = peer_node("uns", [4u8; 32]);
    d_uns.id = 88;
    d_uns.unsigned_peer_api_only = true;

    let id_a = db.upsert(&a);
    let _id_b = db.upsert(&b);
    // Changing A's hostname while keeping A live must NOT let dotted bare hostname B spoof `host-a.ts.net`.
    let mut a_renamed = a.clone();
    a_renamed.hostname = "host-a-new".to_owned();
    assert_eq!(db.upsert(&a_renamed), id_a);
    assert!(
        db.get(&"host-a.ts.net").is_none(),
        "dotted bare hostname without tailnet must not spoof vacated fqdn"
    );

    // Legitimate sibling sharing both hostname and tailnet rehomes both bare and fqdn entries.
    let mut s1 = peer_node("svc", [5u8; 32]);
    s1.stable_id = ts_control::StableNodeId("node-s1".to_owned());
    s1.tailnet = Some("ts.net".to_owned());
    let mut s2 = peer_node("svc", [6u8; 32]);
    s2.stable_id = ts_control::StableNodeId("node-s2".to_owned());
    s2.tailnet = Some("ts.net".to_owned());
    let id_s1 = db.upsert(&s1);
    let _id_s2 = db.upsert(&s2);
    assert_eq!(db.get(&"svc.ts.net").unwrap().0, id_s1);
    s1.hostname = "svc-new".to_owned();
    assert_eq!(db.upsert(&s1), id_s1);
    assert_eq!(db.get(&"svc").unwrap().1.stable_id, s2.stable_id);
    assert_eq!(db.get(&"svc.ts.net").unwrap().1.stable_id, s2.stable_id);

    // `control_idx` tier priority: unsigned (0) cannot shadow expired (1), which cannot shadow live (2).
    let id_exp = db.upsert(&c_exp);
    db.upsert(&d_uns);
    assert_eq!(db.get(&88i64).unwrap().0, id_exp);
}

#[tokio::test]
async fn post_93fc38e_zero_peer_live_map_and_tsmp_disco_conflict_guard() {
    use crate::actor::Spawn as _;

    struct Tap(Arc<std::sync::Mutex<Vec<(bool, usize)>>>);
    impl Actor for Tap {
        type Args = Arc<std::sync::Mutex<Vec<(bool, usize)>>>;
        type Error = Error;
        async fn on_start(a: Self::Args, _s: ActorRef<Self>) -> Result<Self, Self::Error> {
            Ok(Self(a))
        }
    }
    impl Message<Arc<PeerState>> for Tap {
        type Reply = ();
        async fn handle(&mut self, m: Arc<PeerState>, _c: &mut Context<Self, Self::Reply>) {
            self.0
                .lock()
                .unwrap()
                .push((m.from_cache, m.peers.peers().len()));
        }
    }

    let env = test_env();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let tap = Tap::spawn(seen.clone());
    let tracker = PeerTracker::spawn(env.clone());
    env.subscribe::<Arc<PeerState>>(&tap).await.unwrap();
    drop(tracker.ask(AllPeers).await.unwrap());

    let cached_peer = peer_node("cached-only", [0x31u8; 32]);
    env.publish(Arc::new(ts_control::StateUpdate {
        from_cache: true,
        peer_update: Some(ts_control::PeerUpdate::Full(vec![cached_peer])),
        ..Default::default()
    }))
    .await
    .unwrap();
    await_peer_count(&tracker, 1).await;

    // A 0-peer live `Full(vec![])` `new_map_session` must publish `from_cache = false` and evict cached peers.
    env.publish(Arc::new(ts_control::StateUpdate {
        from_cache: false,
        new_map_session: true,
        peer_update: Some(ts_control::PeerUpdate::Full(Vec::new())),
        ..Default::default()
    }))
    .await
    .unwrap();
    await_peer_count(&tracker, 0).await;
    assert_eq!(*seen.lock().unwrap(), vec![(true, 1), (false, 0)]);

    // Control-learned disco key conflict guard: live signed peer with disco key evicts stale unsigned holder.
    let shared_dk = ts_keys::DiscoPrivateKey::random().public_key();
    let mut unsigned_p = peer_node("unsigned-holder", [0x32u8; 32]);
    unsigned_p.unsigned_peer_api_only = true;
    unsigned_p.disco_key = Some(shared_dk);
    let mut live_p = peer_node("signed-owner", [0x33u8; 32]);
    live_p.disco_key = Some(shared_dk);
    let mut db = PeerDb::default();
    let _u = db.upsert(&unsigned_p);
    let live_id = db.upsert(&live_p);
    assert_eq!(db.get(&shared_dk).unwrap().0, live_id);
}

#[tokio::test]
async fn post_e7ead44_tailnet_scoped_names_live_gate_reset_and_expired_disco() {
    let mut db = PeerDb::default();
    db.set_local_tailnet(Some("home.ts.net".to_owned()));
    let mut foreign = peer_node("gw", [0x41u8; 32]);
    foreign.tailnet = Some("corp.ts.net".to_owned());
    let mut local = peer_node("gw", [0x42u8; 32]);
    local.tailnet = Some("home.ts.net".to_owned());
    db.upsert(&foreign);
    assert!(
        db.get(&"gw").is_none(),
        "bare hostname from foreign tailnet must not resolve in local tailnet"
    );
    let local_id = db.upsert(&local);
    assert_eq!(db.get(&"gw").unwrap().0, local_id);

    // Live-vs-live `set_inactive_disco_key` displacement clears the displaced peer's reverse entry.
    let displaced_dk = ts_keys::DiscoPrivateKey::random().public_key();
    let mut pa = peer_node("ia", [0x46u8; 32]);
    pa.disco_key = Some(ts_keys::DiscoPrivateKey::random().public_key());
    let mut pb = peer_node("ib", [0x47u8; 32]);
    pb.disco_key = Some(ts_keys::DiscoPrivateKey::random().public_key());
    let ida = db.upsert(&pa);
    let idb = db.upsert(&pb);
    db.set_inactive_disco_key(ida, Some(displaced_dk));
    db.set_inactive_disco_key(idb, Some(displaced_dk));
    assert_eq!(db.inactive_disco_key(ida), None);
    assert_eq!(db.inactive_disco_key(idb), Some(displaced_dk));

    // Self-key disco learning is ignored and expired peers cannot overwrite a live disco owner.
    use crate::actor::Spawn as _;
    struct StateTap(Arc<std::sync::Mutex<Option<Arc<PeerState>>>>);
    impl Actor for StateTap {
        type Args = Arc<std::sync::Mutex<Option<Arc<PeerState>>>>;
        type Error = Error;
        async fn on_start(a: Self::Args, _s: ActorRef<Self>) -> Result<Self, Self::Error> {
            Ok(Self(a))
        }
    }
    impl Message<Arc<PeerState>> for StateTap {
        type Reply = ();
        async fn handle(&mut self, m: Arc<PeerState>, _c: &mut Context<Self, Self::Reply>) {
            *self.0.lock().unwrap() = Some(m);
        }
    }
    let env = test_env();
    let latest = Arc::new(std::sync::Mutex::new(None));
    let tap = StateTap::spawn(latest.clone());
    let tracker = PeerTracker::spawn(env.clone());
    env.subscribe::<Arc<PeerState>>(&tap).await.unwrap();
    drop(tracker.ask(AllPeers).await.unwrap());
    let shared_dk = ts_keys::DiscoPrivateKey::random().public_key();
    let mut live_p = peer_node("live-disco", [0x43u8; 32]);
    live_p.disco_key = Some(shared_dk);
    let mut exp_p = peer_node("exp-disco", [0x44u8; 32]);
    exp_p.expired = true;
    exp_p.disco_key = Some(shared_dk);
    env.publish(Arc::new(ts_control::StateUpdate {
        from_cache: false,
        new_map_session: true,
        peer_update: Some(ts_control::PeerUpdate::Full(vec![live_p.clone(), exp_p])),
        ..Default::default()
    }))
    .await
    .unwrap();
    await_peer_count(&tracker, 2).await;
    let state = latest.lock().unwrap().clone().expect("PeerState published");
    let got_id = state
        .peers
        .get(&shared_dk)
        .expect("live peer owns disco key")
        .0;
    assert_eq!(
        state.peers.get(&got_id).unwrap().1.stable_id,
        live_p.stable_id
    );

    // Cached-only `peer_by_node_key` returns None when `!has_live_peers`.
    let env2 = test_env();
    let latest2 = Arc::new(std::sync::Mutex::new(None));
    let tap2 = StateTap::spawn(latest2.clone());
    let tracker2 = PeerTracker::spawn(env2.clone());
    env2.subscribe::<Arc<PeerState>>(&tap2).await.unwrap();
    drop(tracker2.ask(AllPeers).await.unwrap());
    env2.publish(Arc::new(ts_control::StateUpdate {
        from_cache: true,
        new_map_session: true,
        peer_update: Some(ts_control::PeerUpdate::Full(vec![peer_node(
            "cached-secret",
            [0x45u8; 32],
        )])),
        ..Default::default()
    }))
    .await
    .unwrap();
    await_peer_count(&tracker2, 1).await;
    let _cached_state = latest2
        .lock()
        .unwrap()
        .clone()
        .expect("cached PeerState published");
    assert!(
        tracker2
            .ask(PeerByNodeKey {
                key: ts_keys::NodePublicKey::from([0x45u8; 32]),
            })
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn post_33064f1_fqdn_tie_break_and_tsmp_alternation_cooldown() {
    let mut db = PeerDb::default();
    let mut z = peer_node("z-id", [0x51u8; 32]);
    z.hostname = "dup".to_owned();
    z.tailnet = Some("ts.net".to_owned());
    let mut a = peer_node("a-id", [0x52u8; 32]);
    a.hostname = "dup".to_owned();
    a.tailnet = Some("ts.net".to_owned());
    let id_a = db.upsert(&a);
    let _id_z = db.upsert(&z);
    assert_eq!(
        db.get(&"dup.ts.net").unwrap().0,
        id_a,
        "live-vs-live fqdn_key must keep smaller stable_id"
    );

    // Alternating TSMP disco-key advertisements hit the per-peer cooldown after burst (4).
    let mut tracker = PeerTracker::for_test(test_env());
    let p = peer_node("flap", [0x53u8; 32]);
    let pid = tracker.peer_db.upsert(&p);
    let k1 = ts_keys::DiscoPrivateKey::random().public_key();
    let k2 = ts_keys::DiscoPrivateKey::random().public_key();
    let mut accepted = 0usize;
    for i in 0..8 {
        if tracker.learn_disco_key(pid, if i % 2 == 0 { k1 } else { k2 }) {
            accepted += 1;
        }
    }
    assert_eq!(accepted, 4, "TSMP burst must cap rapid alternations at 4");
}

#[tokio::test]
async fn post_7f7a06a_control_disco_cannot_steal_live_tsmp_disco_key() {
    let mut tracker = PeerTracker::for_test(test_env());
    let now = local_now();
    let mut a = peer_node("peer-a", [0x61u8; 32]);
    a.id = 1;
    let id_a = tracker.upsert_from_control(&a, now);
    let tsmp_dk = ts_keys::DiscoPrivateKey::random().public_key();
    assert!(tracker.learn_disco_key(id_a, tsmp_dk));
    // Unverified TSMP pre-claim by peer-a MUST be cleared when control assigns `tsmp_dk` to peer-b.
    let mut b = peer_node("peer-b", [0x62u8; 32]);
    b.id = 2;
    b.disco_key = Some(tsmp_dk);
    let id_b = tracker.upsert_from_control(&b, now);
    assert_eq!(
        tracker.peer_db.get(&id_a).and_then(|(_, n)| n.disco_key),
        None
    );
    assert_eq!(
        tracker.peer_db.get(&id_b).and_then(|(_, n)| n.disco_key),
        Some(tsmp_dk)
    );
    // A control-assigned key held by peer-b cannot be stolen by peer-c.
    let mut c = peer_node("peer-c", [0x63u8; 32]);
    c.id = 3;
    c.disco_key = Some(tsmp_dk);
    let id_c = tracker.upsert_from_control(&c, now);
    assert_eq!(
        tracker.peer_db.get(&id_b).and_then(|(_, n)| n.disco_key),
        Some(tsmp_dk)
    );
    assert_eq!(
        tracker.peer_db.get(&id_c).and_then(|(_, n)| n.disco_key),
        None
    );
    // A TSMP key verified via `observe_disco_key` on peer-a cannot be stolen by peer-d.
    let verified_dk = ts_keys::DiscoPrivateKey::random().public_key();
    assert!(tracker.learn_disco_key(id_a, verified_dk));
    let _ = tracker.observe_disco_key(id_a, verified_dk, true);
    let mut d = peer_node("peer-d", [0x64u8; 32]);
    d.id = 4;
    d.disco_key = Some(verified_dk);
    let id_d = tracker.upsert_from_control(&d, now);
    assert_eq!(
        tracker.peer_db.get(&id_a).and_then(|(_, n)| n.disco_key),
        Some(verified_dk)
    );
    assert_eq!(
        tracker.peer_db.get(&id_d).and_then(|(_, n)| n.disco_key),
        None
    );
}

#[test]
fn post_35f8b10_foreign_peer_cannot_overwrite_live_local_in_peer_db() {
    let mut db = PeerDb::default();
    db.set_local_tailnet(Some("home.ts.net".to_owned()));
    let mut local = peer_node("gw", [0x71u8; 32]);
    local.id = 10;
    local.tailnet = Some("home.ts.net".to_owned());
    let dk = ts_keys::DiscoPrivateKey::random().public_key();
    local.disco_key = Some(dk);
    local.tailnet_address.ipv4 = "100.64.0.10/32".parse().unwrap();
    let id_local = db.upsert(&local);

    let mut foreign = peer_node("gw", [0x71u8; 32]);
    foreign.id = 10;
    foreign.stable_id = ts_control::StableNodeId("foreign-gw".to_owned());
    foreign.tailnet = Some("other.ts.net".to_owned());
    foreign.disco_key = Some(dk);
    foreign.tailnet_address.ipv4 = "100.64.0.10/32".parse().unwrap();
    let _ = db.upsert(&foreign);

    assert_eq!(db.get(&local.node_key).map(|(id, _)| id), Some(id_local));
    assert_eq!(db.get(&dk).map(|(id, _)| id), Some(id_local));
    assert_eq!(db.get(&10i64).map(|(id, _)| id), Some(id_local));
    assert_eq!(db.get(&"gw").map(|(id, _)| id), Some(id_local));
    assert_eq!(
        db.get(&"100.64.0.10".parse::<core::net::IpAddr>().unwrap())
            .map(|(id, _)| id),
        Some(id_local)
    );
}

#[test]
fn post_44e71b3_set_local_tailnet_rebuilds_all_unique_indices_and_clears_foreign_dup() {
    let mut db = PeerDb::default();
    let dk = ts_keys::DiscoPrivateKey::random().public_key();
    let k81 = ts_keys::NodePrivateKey::from([0x11u8; 32])
        .public_key()
        .to_bytes();
    let mut local = peer_node("gw", k81);
    local.id = 20;
    local.stable_id = ts_control::StableNodeId("local-gw".to_owned());
    local.tailnet = Some("home.ts.net".to_owned());
    local.disco_key = Some(dk);
    local.tailnet_address.ipv4 = "100.64.0.20/32".parse().unwrap();
    let id_local = db.upsert(&local);

    let mut foreign = peer_node("gw", k81);
    foreign.id = 20;
    foreign.stable_id = ts_control::StableNodeId("foreign-gw".to_owned());
    foreign.tailnet = Some("other.ts.net".to_owned());
    foreign.disco_key = Some(dk);
    foreign.tailnet_address.ipv4 = "100.64.0.20/32".parse().unwrap();
    let id_foreign = db.upsert(&foreign);
    assert_eq!(db.has(&20i64), Some(id_foreign));

    assert!(db.set_local_tailnet(Some("home.ts.net".to_owned())));
    assert_eq!(db.has(&20i64), Some(id_local));
    assert_eq!(db.has(&local.node_key), Some(id_local));
    assert_eq!(db.has(&dk), Some(id_local));
    assert_eq!(
        db.has(&"100.64.0.20".parse::<core::net::IpAddr>().unwrap()),
        Some(id_local)
    );
}

#[tokio::test]
async fn post_44e71b3_unauthenticated_pong_does_not_verify_tsmp_and_foreign_dup_clears_disco() {
    let mut tracker = PeerTracker::for_test(test_env());
    let now = local_now();
    let mut peer_a = peer_node(
        "peer-a",
        ts_keys::NodePrivateKey::from([0x12u8; 32])
            .public_key()
            .to_bytes(),
    );
    let from_control = DiscoPublicKey::from([0x40u8; 32]);
    let tsmp_dk = DiscoPublicKey::from([0x25u8; 32]);
    let readvertised = DiscoPublicKey::from([0x5au8; 32]);
    peer_a.disco_key = Some(from_control);
    let id_a = tracker.upsert_from_control(&peer_a, now);
    assert!(tracker.learn_disco_key(id_a, tsmp_dk));
    assert!(tracker.peer_db.is_unverified_tsmp(id_a));
    assert!(
        !tracker.observe_disco_key(id_a, tsmp_dk, false),
        "unauthenticated Pong must not promote TSMP key to verified"
    );
    assert!(tracker.peer_db.is_unverified_tsmp(id_a));
    assert!(
        tracker.observe_disco_key(id_a, tsmp_dk, true),
        "node-key-authenticated frame must verify active TSMP key"
    );
    assert!(!tracker.peer_db.is_unverified_tsmp(id_a));

    tracker
        .peer_db
        .set_local_tailnet(Some("home.ts.net".to_owned()));
    let k82 = ts_keys::NodePrivateKey::from([0x13u8; 32])
        .public_key()
        .to_bytes();
    let mut local = peer_node("gw", k82);
    local.tailnet = Some("home.ts.net".to_owned());
    local.disco_key = Some(from_control);
    let mut foreign = peer_node("gw", k82);
    foreign.stable_id = ts_control::StableNodeId("foreign-dup".to_owned());
    foreign.tailnet = Some("other.ts.net".to_owned());
    foreign.disco_key = Some(readvertised);
    let _id_local = tracker.upsert_from_control(&local, now);
    let id_foreign = tracker.upsert_from_control(&foreign, now);
    assert_eq!(
        tracker
            .peer_db
            .get(&id_foreign)
            .and_then(|(_, n)| n.disco_key),
        None,
        "foreign duplicate of live local peer must have disco_key cleared"
    );
}

#[tokio::test]
async fn post_d1d7da5_foreign_then_local_cofactor_displacement() {
    let now = local_now();
    let mut tracker = PeerTracker::for_test(test_env());
    tracker
        .peer_db
        .set_local_tailnet(Some("home.ts.net".to_owned()));
    let k91 = ts_keys::NodePrivateKey::from([0x14u8; 32])
        .public_key()
        .to_bytes();
    let mut foreign = peer_node("f", k91);
    foreign.tailnet = Some("other.ts.net".to_owned());
    let mut local = peer_node("l", k91);
    local.tailnet = Some("home.ts.net".to_owned());
    let id_f = tracker.upsert_from_control(&foreign, now);
    assert!(tracker.peer_db.is_tunnel_peer_owner(id_f));
    let id_l = tracker.upsert_from_control(&local, now);
    assert!(
        tracker.peer_db.is_tunnel_peer_owner(id_l),
        "live local peer must take ownership over previously inserted foreign peer"
    );
    assert!(
        !tracker.peer_db.is_tunnel_peer_owner(id_f),
        "displaced foreign peer must no longer be tunnel peer owner"
    );
}

#[test]
fn post_dc9425c_retain_sibling_promotion_tailnet_downgrade_and_cached_vip_owners() {
    let mut db = PeerDb::default();
    db.set_local_tailnet(Some("home.ts.net".to_owned()));
    let k = ts_keys::NodePrivateKey::from([0x15u8; 32])
        .public_key()
        .to_bytes();
    let mut owner = peer_node("local", k);
    owner.tailnet = Some("home.ts.net".to_owned());
    owner.stable_id = ts_control::StableNodeId("a-local".to_owned());
    let mut sibling = peer_node("foreign", k);
    sibling.tailnet = Some("other.ts.net".to_owned());
    sibling.stable_id = ts_control::StableNodeId("b-foreign".to_owned());
    let id_owner = db.upsert(&owner);
    let id_sib = db.upsert(&sibling);
    assert!(db.is_tunnel_peer_owner(id_owner));
    assert!(!db.is_tunnel_peer_owner(id_sib));

    // Removing the owner via `retain` promotes the surviving canonical sibling.
    db.retain(|id, _| id != id_owner);
    assert!(db.is_tunnel_peer_owner(id_sib));
    assert!(db.vip_owners().is_empty());

    // Downgrading a local owner to foreign promotes another live local sibling.
    let mut local2 = peer_node("local2", k);
    local2.tailnet = Some("home.ts.net".to_owned());
    local2.stable_id = ts_control::StableNodeId("c-local".to_owned());
    let id_l2 = db.upsert(&local2);
    assert!(db.is_tunnel_peer_owner(id_l2));
    let mut local3 = peer_node("local3", k);
    local3.tailnet = Some("home.ts.net".to_owned());
    local3.stable_id = ts_control::StableNodeId("d-local".to_owned());
    let id_l3 = db.upsert(&local3);
    assert!(db.is_tunnel_peer_owner(id_l2));
    local2.tailnet = Some("other.ts.net".to_owned());
    assert!(!db.would_win_node_key(&local2));
    let _ = db.upsert(&local2);
    assert!(db.is_tunnel_peer_owner(id_l3));
    assert!(!db.is_tunnel_peer_owner(id_l2));
}

#[test]
fn post_d4ccb32_would_win_node_key_local_expiry_and_foreign_tiebreak() {
    let k = ts_keys::NodePrivateKey::from([0x63u8; 32])
        .public_key()
        .to_bytes();
    let mut db = PeerDb::default();
    db.set_local_tailnet(Some("home.ts.net".to_owned()));

    // 1) Local owner downgrading to expired must lose to live foreign sibling.
    let mut local_z = peer_node("local-z", k);
    local_z.tailnet = Some("home.ts.net".to_owned());
    local_z.stable_id = ts_control::StableNodeId("z-node".to_owned());
    let mut foreign_a = peer_node("foreign-a", k);
    foreign_a.tailnet = Some("other.ts.net".to_owned());
    foreign_a.stable_id = ts_control::StableNodeId("a-node".to_owned());
    let id_z = db.upsert(&local_z);
    let _id_a = db.upsert(&foreign_a);
    assert!(db.is_tunnel_peer_owner(id_z));

    local_z.expired = true;
    assert!(!db.would_win_node_key(&local_z));

    // 2) Live local "z" downgrading to foreign must lose to live foreign "a" ("a" < "z").
    local_z.expired = false;
    local_z.tailnet = Some("other.ts.net".to_owned());
    assert!(!db.would_win_node_key(&local_z));
}

#[tokio::test]
async fn reconnect_full_500_peers_reuses_cached_cofactors_and_preserves_ownership() {
    let now = local_now();
    let mut tracker = PeerTracker::for_test(test_env());
    tracker
        .peer_db
        .set_local_tailnet(Some("home.ts.net".to_owned()));

    let mut peers = Vec::with_capacity(500);
    for i in 0..500u16 {
        let mut nk_seed = [0u8; 32];
        nk_seed[1..3].copy_from_slice(&(i + 1).to_le_bytes());
        nk_seed[4] = 0x5a;
        let nk = ts_keys::NodePrivateKey::from(nk_seed)
            .public_key()
            .to_bytes();

        let mut dk_seed = [0u8; 32];
        dk_seed[1..3].copy_from_slice(&(i + 1).to_le_bytes());
        dk_seed[4] = 0xa5;
        let dk = ts_keys::DiscoPrivateKey::from(dk_seed).public_key();

        let mut n = peer_node(&format!("peer-{i:04}"), nk);
        n.id = i64::from(i) + 100;
        n.tailnet = Some("home.ts.net".to_owned());
        n.disco_key = Some(dk);
        let hi = ((i / 250) + 1) as u8;
        let lo = ((i % 250) + 1) as u8;
        let v4: ipnet::IpNet = format!("100.64.{hi}.{lo}/32").parse().unwrap();
        n.addresses = vec![v4];
        n.tailnet_address.ipv4 = format!("100.64.{hi}.{lo}/32").parse().unwrap();
        n.accepted_routes = vec![v4];
        peers.push(n);
    }

    // Initial Full(500) connect.
    let (up1, del1) = tracker.apply_peer_update(&ts_control::PeerUpdate::Full(peers.clone()), now);
    assert_eq!(up1.len(), 500);
    assert!(del1.is_empty());
    assert_eq!(tracker.peer_db.peers().len(), 500);
    for n in &peers {
        let id = tracker.peer_db.has(&n.stable_id).expect("peer indexed");
        assert!(tracker.peer_db.is_tunnel_peer_owner(id));
        assert!(
            tracker
                .peer_db
                .cached_node_key_cofactor(&n.node_key)
                .is_some()
        );
        assert_eq!(tracker.peer_db.has(n.disco_key.as_ref().unwrap()), Some(id));
    }

    // Reconnect Full(500) with unchanged keys + one rotated key + one endpoint/online refresh:
    // previously O(N^2) X25519 scalar multiplications (~500,000 DH ops); now O(N) hash lookups.
    let mut reconnect_peers = peers.clone();
    reconnect_peers[7].online = Some(true);
    let rotated_nk = ts_keys::NodePrivateKey::from([0xeeu8; 32])
        .public_key()
        .to_bytes();
    reconnect_peers[42].node_key = rotated_nk.into();

    let t0 = std::time::Instant::now();
    let (up2, del2) =
        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(reconnect_peers.clone()), now);
    let elapsed = t0.elapsed();
    assert_eq!(up2.len(), 500);
    assert!(del2.is_empty());
    assert!(
        elapsed < std::time::Duration::from_secs(1),
        "500-peer reconnect Full snapshot took too long ({elapsed:?}); expected O(N) cached path"
    );
    let id42 = tracker
        .peer_db
        .has(&reconnect_peers[42].stable_id)
        .expect("rotated peer indexed");
    assert!(tracker.peer_db.is_tunnel_peer_owner(id42));
    assert_eq!(
        tracker.peer_db.has(&reconnect_peers[42].node_key),
        Some(id42)
    );
    assert_eq!(tracker.peer_db.has(&peers[42].node_key), None);
}

#[tokio::test]
async fn peer_db_clone_shares_node_arcs_and_pure_peer_seen_change_skips_publish() {
    use crate::actor::Spawn as _;

    let nk1 = ts_keys::NodePrivateKey::from([0x31u8; 32])
        .public_key()
        .to_bytes();
    let nk2 = ts_keys::NodePrivateKey::from([0x32u8; 32])
        .public_key()
        .to_bytes();
    let mut n1 = peer_node("cow-alpha", nk1);
    n1.id = 701;
    let mut n2 = peer_node("cow-beta", nk2);
    n2.id = 702;

    let mut db1 = PeerDb::default();
    let id1 = db1.upsert(&n1);
    let id2 = db1.upsert(&n2);
    let mut db2 = db1.clone();

    assert!(
        Arc::ptr_eq(db1.node_arc(&id1).unwrap(), db2.node_arc(&id1).unwrap()),
        "PeerDb::clone must share Arc<Node> allocations without deep cloning Node structs"
    );
    assert!(
        Arc::ptr_eq(db1.node_arc(&id2).unwrap(), db2.node_arc(&id2).unwrap()),
        "PeerDb::clone must share Arc<Node> allocations for all peers"
    );

    assert!(db2.set_online(n1.id, Some(true)));
    assert!(db2.set_last_seen(n1.id, Some(local_now())));
    assert!(
        !Arc::ptr_eq(db1.node_arc(&id1).unwrap(), db2.node_arc(&id1).unwrap()),
        "mutating peer 1 via COW must detach only peer 1's Arc<Node>"
    );
    assert!(
        Arc::ptr_eq(db1.node_arc(&id2).unwrap(), db2.node_arc(&id2).unwrap()),
        "untouched peer 2 must remain pointer-identical across COW mutation of peer 1"
    );
    assert_eq!(db1.get(&id1).unwrap().1.online, None);
    assert_eq!(db2.get(&id1).unwrap().1.online, Some(true));

    // Actor-level liveness filtering: pure `PeerSeenChange` skips `PeerState` broadcast, whereas
    // `OnlineChange` publishes `PeerState { liveness_only: true, .. }`.
    struct LogTap(Arc<std::sync::Mutex<Vec<Arc<PeerState>>>>);
    impl Actor for LogTap {
        type Args = Arc<std::sync::Mutex<Vec<Arc<PeerState>>>>;
        type Error = Error;
        async fn on_start(a: Self::Args, _s: ActorRef<Self>) -> Result<Self, Self::Error> {
            Ok(Self(a))
        }
    }
    impl Message<Arc<PeerState>> for LogTap {
        type Reply = ();
        async fn handle(&mut self, m: Arc<PeerState>, _c: &mut Context<Self, Self::Reply>) {
            self.0.lock().unwrap().push(m);
        }
    }

    let env = test_env();
    let seen_states = Arc::new(std::sync::Mutex::new(Vec::new()));
    let tap = LogTap::spawn(Arc::clone(&seen_states));
    let tracker = PeerTracker::spawn(env.clone());
    env.subscribe::<Arc<PeerState>>(&tap).await.unwrap();
    drop(tracker.ask(AllPeers).await.unwrap());

    env.publish(Arc::new(ts_control::StateUpdate {
        from_cache: false,
        new_map_session: true,
        peer_update: Some(ts_control::PeerUpdate::Full(vec![n1.clone(), n2.clone()])),
        ..Default::default()
    }))
    .await
    .unwrap();
    await_peer_count(&tracker, 2).await;
    tokio::task::yield_now().await;
    {
        let log = seen_states.lock().unwrap();
        assert_eq!(log.len(), 1);
        assert!(!log[0].liveness_only);
    }

    // Pure `PeerSeenChange` (channel D): updates `last_seen` & `peer_watch` without broadcasting `PeerState`.
    let mut watch_rx = tracker.ask(WatchNetmap).await.unwrap();
    let _ = watch_rx.borrow_and_update();
    env.publish(Arc::new(ts_control::StateUpdate {
        from_cache: false,
        peer_seen_change: std::collections::BTreeMap::from([(n1.id, true)]),
        ..Default::default()
    }))
    .await
    .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(1), watch_rx.changed())
        .await
        .expect("peer_watch should refresh on PeerSeenChange")
        .unwrap();
    let p1_after_seen = tracker
        .ask(PeerByStableId {
            stable_id: n1.stable_id.clone(),
        })
        .await
        .unwrap()
        .unwrap();
    assert!(p1_after_seen.last_seen.is_some());
    assert_eq!(
        seen_states.lock().unwrap().len(),
        1,
        "pure PeerSeenChange must emit 0 PeerState broadcasts"
    );

    // `OnlineChange` (channel C): MUST broadcast `PeerState { liveness_only: true, .. }`.
    env.publish(Arc::new(ts_control::StateUpdate {
        from_cache: false,
        online_change: std::collections::BTreeMap::from([(n1.id, true)]),
        ..Default::default()
    }))
    .await
    .unwrap();
    for _ in 0..20 {
        if seen_states.lock().unwrap().len() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let log = seen_states.lock().unwrap();
    assert_eq!(log.len(), 2, "OnlineChange must emit a PeerState broadcast");
    assert!(
        log[1].liveness_only,
        "OnlineChange-only update must set PeerState.liveness_only = true"
    );
    assert_eq!(
        log[1].peers.get(&id1).unwrap().1.online,
        Some(true),
        "published snapshot must carry updated online=true state"
    );
}
