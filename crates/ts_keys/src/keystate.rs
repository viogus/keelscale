use core::fmt::{Debug, Display, Formatter};

use crate::{
    DiscoKeyPair, MachineKeyPair, MachinePrivateKey, NodeKeyPair, NodePrivateKey, NodePublicKey,
};

/// The portion of the key state that should be retained between runs of the same device.
///
/// Disco keys are ephemeral and should be generated anew each time a device runs, so are
/// excluded from this state.
///
/// # At-rest protection is the embedder's responsibility
///
/// The secret-bearing fields here are zeroized in memory on drop (the dedicated key types),
/// but that is an in-process hygiene
/// measure only. Protecting this state **at rest** — restrictive file permissions (e.g. `0o600`),
/// full-disk or filesystem encryption, secure-enclave/keyring storage — is entirely the
/// responsibility of the embedding application that serializes and writes it to durable storage.
/// This crate neither reads nor writes files and makes no at-rest guarantee (see `SECURITY.md`).
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PersistState {
    /// The [`MachinePrivateKey`] for the hardware this Tailnet peer runs on.
    pub machine_key: MachinePrivateKey,

    /// The [`NodePrivateKey`] for this Tailnet peer.
    pub node_key: NodePrivateKey,

    /// The node's PREVIOUS node public key, recorded during a node-key rotation so the next
    /// registration sends it as `RegisterRequest.OldNodeKey` for key continuity (Go's `regen` flow).
    /// `None` outside a rotation (the default). Reactive / embedder-driven — matching Go, this fork
    /// does NOT auto-rotate the node key before expiry (Go deliberately doesn't either; key expiry is
    /// a human-re-auth control). See [`PersistState::rotate_node_key`].
    #[cfg_attr(feature = "serde", serde(default))]
    pub old_node_key: Option<NodePublicKey>,

    /// The node's PREVIOUS node private key retained ONLY while an unconfirmed node-key rotation is
    /// in flight (`Some` between `rotate_node_key` and either `clear_old_node_key` on register
    /// confirmation or `rollback_node_key` on auth rejection / unauthenticated restart). Mirrors
    /// Go Tailscale retaining the prior private key until control accepts the rotated key, so a
    /// rejected one-shot auth key or mid-rotation power loss never strands the node's identity.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub old_node_private_key: Option<NodePrivateKey>,
}

impl PersistState {
    /// Rotate the node key for re-registration, mirroring Go's `regen` flow: record the current
    /// node public key as [`old_node_key`](PersistState::old_node_key) and replace the node key with
    /// a freshly-generated one. The next registration that uses this state will send the prior key
    /// as `RegisterRequest.OldNodeKey`, so control links the new node key to the node's existing
    /// identity instead of treating it as a brand-new node.
    ///
    /// This is the embedder-driven rotation primitive (re-create the device with the returned state).
    /// It is reactive, NOT a pre-expiry auto-rotator: Go has no such timer, because node-key expiry
    /// is a deliberate periodic human/IdP re-attestation control. Re-registration still requires a
    /// valid auth credential, exactly as a fresh registration does.
    pub fn rotate_node_key(&mut self) {
        if self.old_node_key.is_none() {
            self.old_node_key = Some(self.node_key.public_key());
            self.old_node_private_key = Some(self.node_key.clone());
        }
        self.node_key = NodePrivateKey::random();
    }

    /// Release the rotation anchor and backup private key after control confirms the rotated key.
    pub fn clear_old_node_key(&mut self) {
        self.old_node_key = None;
        self.old_node_private_key = None;
    }

    /// Roll an unconfirmed node-key rotation back to the preserved prior node key.
    pub fn rollback_node_key(&mut self) -> bool {
        if let Some(prev) = self.old_node_private_key.take() {
            self.node_key = prev;
            self.old_node_key = None;
            true
        } else {
            false
        }
    }
}

impl From<&NodeState> for PersistState {
    fn from(value: &NodeState) -> Self {
        Self {
            // `.clone()` (not a bare field read): the private keys are no longer `Copy`, so copying
            // them out of a `&NodeState` is now an explicit clone. The original keys stay owned by
            // `value` and zeroize on their own drop.
            node_key: value.node_keys.private.clone(),
            machine_key: value.machine_keys.private.clone(),
            old_node_key: value.old_node_key,
            old_node_private_key: value.old_node_private_key.clone(),
        }
    }
}

impl From<NodeState> for PersistState {
    fn from(value: NodeState) -> Self {
        Self::from(&value)
    }
}

impl Default for PersistState {
    fn default() -> Self {
        Self {
            machine_key: MachinePrivateKey::random(),
            node_key: NodePrivateKey::random(),
            old_node_key: None,
            old_node_private_key: None,
        }
    }
}

/// The complete runtime key state for a Tailscale node.
#[derive(Clone, Default)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize))]
pub struct NodeState {
    /// The [`DiscoKeyPair`] this Tailnet peer uses for the Disco protocol.
    ///
    /// These should be randomly generated for each run of a Tailscale device.
    pub disco_keys: DiscoKeyPair,

    /// The [`MachineKeyPair`] for the hardware this Tailnet peer runs on.
    pub machine_keys: MachineKeyPair,

    /// The [`NodeKeyPair`] for this Tailnet peer.
    pub node_keys: NodeKeyPair,

    /// The node's previous node public key during a rotation (see
    /// [`PersistState::old_node_key`]). Threaded to registration as `RegisterRequest.OldNodeKey`.
    #[cfg_attr(feature = "serde", serde(default))]
    pub old_node_key: Option<NodePublicKey>,

    /// Preserved prior [`NodePrivateKey`] while an unconfirmed rotation is in flight (see
    /// [`PersistState::old_node_private_key`]).
    #[cfg_attr(feature = "serde", serde(default))]
    pub old_node_private_key: Option<NodePrivateKey>,
}

impl Debug for NodeState {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("NodeState")
            .field(&self.machine_keys.public)
            .field(&self.node_keys.public)
            .field(&self.disco_keys.public)
            .finish()
    }
}

impl Display for NodeState {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        Debug::fmt(self, f)
    }
}

impl NodeState {
    /// Generate a new [`NodeState`]. All keys get random values.
    pub fn generate() -> Self {
        Default::default()
    }

    /// Rotate the node key for re-registration, the runtime twin of
    /// [`PersistState::rotate_node_key`]: record the current node public key as
    /// [`old_node_key`](NodeState::old_node_key) and replace the [`node_keys`](NodeState::node_keys)
    /// pair with a freshly-generated one. The next registration built from this state sends the prior
    /// key as `RegisterRequest.OldNodeKey`, so control links the new node key to the node's existing
    /// identity instead of treating it as a brand-new node (Go's `regen`/`doLogin` flow).
    ///
    /// Only the **node key** rotates. The disco and machine keys are deliberately left untouched.
    /// Once control confirms a rotated node key at runtime, the runtime refreshes its WireGuard
    /// static keypair, `MagicSock` claimed-sender key, DERP client credentials, and persisted state
    /// via `KeyRotationSinks`.
    ///
    /// **`old_node_key` anchor lifecycle.** This records the prior key as `old_node_key` **only if no
    /// rotation anchor is already held** ([`old_node_key`](NodeState::old_node_key) is currently
    /// `None`). A second rotation *before* a successful re-register therefore preserves the
    /// **original** pre-expiry key as the anchor, rather than overwriting it with the intermediate
    /// rotated key — control links a rotation against the key it already knows, so the anchor must
    /// stay pinned to the last *registered* key, not a transient one. The anchor is released back to
    /// `None` by [`clear_old_node_key`](NodeState::clear_old_node_key), which the re-register path
    /// calls on a **successful** register: once control has accepted the rotated key, that key is now
    /// the node's known identity, so a subsequent genuine expiry cycle correctly captures it as the
    /// new anchor. (A runtime caller that drives repeated rotations is additionally expected not to
    /// rotate again while a re-register is unconfirmed; this guard is the belt-and-suspenders.)
    ///
    pub fn rotate_node_key(&mut self) {
        // Preserve an existing anchor: only capture the current key as `old_node_key` /
        // `old_node_private_key` when no anchor is held, so repeated rotations before a successful
        // register (including on a legacy state that already held `old_node_key`) never overwrite
        // the original anchor or record an unregistered intermediate key as rollback target.
        if self.old_node_key.is_none() {
            self.old_node_key = Some(self.node_keys.public);
            self.old_node_private_key = Some(self.node_keys.private.clone());
        }
        self.node_keys = NodeKeyPair::new();
    }

    /// Release the rotation anchor: drop any [`old_node_key`](NodeState::old_node_key) and
    /// [`old_node_private_key`](NodeState::old_node_private_key) back to `None`.
    ///
    /// Called by the re-register path on a **successful** register. After control accepts a rotated
    /// node key, that key is the node's known identity, so the next genuine node-key rotation should
    /// anchor on *it* (capture it fresh as `old_node_key`) rather than re-sending a now-stale prior
    /// key. Paired with [`rotate_node_key`](NodeState::rotate_node_key)'s preserve-if-`Some` guard:
    /// the anchor is captured once per rotation episode and cleared once the episode is confirmed.
    /// A no-op when no anchor is held (the steady-state case — every successful map-poll re-register
    /// calls this and it harmlessly does nothing while `old_node_key` is already `None`).
    pub fn clear_old_node_key(&mut self) {
        self.old_node_key = None;
        self.old_node_private_key = None;
    }

    /// Roll an unconfirmed rotation back to the preserved prior node keypair, clearing both
    /// [`old_node_key`](NodeState::old_node_key) and
    /// [`old_node_private_key`](NodeState::old_node_private_key). Returns `true` if a pending
    /// rotation was rolled back.
    pub fn rollback_node_key(&mut self) -> bool {
        if let Some(prev) = self.old_node_private_key.take() {
            self.node_keys = prev.into();
            self.old_node_key = None;
            true
        } else {
            false
        }
    }
}

impl From<&PersistState> for NodeState {
    fn from(value: &PersistState) -> Self {
        Self {
            disco_keys: Default::default(),
            // `.clone().into()`: building each keypair consumes a private key, which can no longer
            // be `Copy`-d out of the `&PersistState`. Clone the stored key, then derive the pair
            // (the pair's public half is computed from a borrow inside `From<$private>`).
            node_keys: value.node_key.clone().into(),
            machine_keys: value.machine_key.clone().into(),
            old_node_key: value.old_node_key,
            old_node_private_key: value.old_node_private_key.clone(),
        }
    }
}

impl From<PersistState> for NodeState {
    fn from(value: PersistState) -> Self {
        Self::from(&value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotate_node_key_sets_old_and_fresh() {
        let mut state = PersistState::default();
        let before_pub = state.node_key.public_key();

        state.rotate_node_key();

        assert_eq!(state.old_node_key, Some(before_pub));
        assert_ne!(state.node_key.public_key(), before_pub);
    }

    #[test]
    fn node_state_rotate_node_key_sets_old_and_fresh() {
        let mut state = NodeState::generate();
        let before_pub = state.node_keys.public;
        // The other key roles must be preserved across a node-key rotation (only the node key
        // rotates — disco/machine/network-lock are unchanged, which is what keeps tunnels from
        // flapping and keeps a locked-tailnet re-sign possible).
        let disco_before = state.disco_keys.public;
        let machine_before = state.machine_keys.public;

        state.rotate_node_key();

        // Old key recorded, node key replaced with a fresh one.
        assert_eq!(state.old_node_key, Some(before_pub));
        assert_ne!(state.node_keys.public, before_pub);
        // The fresh keypair's public matches its private (it's a real, consistent pair).
        assert_eq!(
            state.node_keys.public,
            NodePublicKey::from(&state.node_keys.private)
        );
        // Every other key role is untouched.
        assert_eq!(state.disco_keys.public, disco_before);
        assert_eq!(state.machine_keys.public, machine_before);
    }

    #[test]
    fn node_state_two_rotations_without_success_preserve_original_anchor() {
        // Two rotations WITHOUT an intervening successful register (no `clear_old_node_key`) must keep
        // the ORIGINAL pre-expiry key as `old_node_key`, never overwrite it with the intermediate
        // rotated key. Control links a rotation against the key it already knows (the last registered
        // one), so a second rotation before recovery must not lose that anchor — the core of the
        // "preserve the original OldNodeKey anchor" fix.
        let mut state = NodeState::generate();
        let original = state.node_keys.public;

        state.rotate_node_key();
        let intermediate = state.node_keys.public;
        assert_eq!(
            state.old_node_key,
            Some(original),
            "first rotation anchors on the original key"
        );
        assert_ne!(intermediate, original);

        state.rotate_node_key();
        assert_eq!(
            state.old_node_key,
            Some(original),
            "a SECOND rotation before a successful register must preserve the ORIGINAL anchor, not \
             overwrite it with the intermediate key"
        );
        assert_ne!(
            state.node_keys.public, intermediate,
            "the node key still rotates fresh on the second rotation"
        );
        assert_ne!(state.node_keys.public, original);
    }

    #[test]
    fn node_state_rotation_after_clear_captures_new_current_key() {
        // After a successful register clears the anchor (`clear_old_node_key`), the NEXT genuine
        // rotation must capture the now-current (already-registered) key as the fresh anchor — not the
        // long-gone original. This is the other half of the anchor lifecycle: clear-on-success lets a
        // later expiry cycle re-anchor correctly.
        let mut state = NodeState::generate();
        let original = state.node_keys.public;

        state.rotate_node_key();
        let current = state.node_keys.public;
        assert_eq!(state.old_node_key, Some(original));

        // A successful register confirms `current` as the node's known identity at control.
        state.clear_old_node_key();
        assert_eq!(
            state.old_node_key, None,
            "a successful register releases the anchor"
        );

        // The next genuine expiry cycle rotates again — now anchoring on `current`, not `original`.
        state.rotate_node_key();
        assert_eq!(
            state.old_node_key,
            Some(current),
            "a rotation AFTER a success captures the new current (registered) key as the anchor"
        );
        assert_ne!(state.node_keys.public, current);
    }

    #[test]
    fn node_state_clear_old_node_key_is_noop_when_none() {
        // The steady-state call: every successful map-poll re-register calls `clear_old_node_key`, and
        // it must harmlessly do nothing while no anchor is held (and leave the live keys untouched).
        let mut state = NodeState::generate();
        let node_before = state.node_keys.public;
        assert_eq!(state.old_node_key, None);

        state.clear_old_node_key();

        assert_eq!(state.old_node_key, None);
        assert_eq!(
            state.node_keys.public, node_before,
            "clearing the anchor must not touch live keys"
        );
    }

    #[test]
    fn node_state_rotate_threads_to_persist_old_node_key() {
        // After a runtime rotation, converting back to a PersistState carries the prior public key as
        // old_node_key (so an embedder persisting the rotated state keeps the OldNodeKey linkage).
        let mut state = NodeState::generate();
        let before_pub = state.node_keys.public;
        state.rotate_node_key();
        let persist = PersistState::from(&state);
        assert_eq!(persist.old_node_key, Some(before_pub));
        assert_eq!(persist.node_key.public_key(), state.node_keys.public);
    }

    #[test]
    fn node_state_threads_old_node_key() {
        let mut persist = PersistState::default();
        let some_pub = NodePrivateKey::random().public_key();
        persist.old_node_key = Some(some_pub);

        let node_state = NodeState::from(&persist);
        assert_eq!(node_state.old_node_key, Some(some_pub));

        let round_trip = PersistState::from(&node_state);
        assert_eq!(round_trip.old_node_key, Some(some_pub));
    }

    #[test]
    fn default_persist_state_has_no_old_key() {
        assert!(PersistState::default().old_node_key.is_none());
    }

    #[cfg(feature = "serde")]
    #[test]
    fn persist_state_old_node_key_serde_default() {
        // A default PersistState round-trips with no old key.
        let json = serde_json::to_string(&PersistState::default()).unwrap();
        let parsed: PersistState = serde_json::from_str(&json).unwrap();
        assert!(parsed.old_node_key.is_none());

        // A serialized form that OMITS `old_node_key` still deserializes (serde(default) →
        // backward-compat with pre-rotation persisted state).
        let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .remove("old_node_key")
            .expect("default serializes the field");
        let parsed: PersistState =
            serde_json::from_value(value).expect("missing old_node_key deserializes via default");
        assert!(parsed.old_node_key.is_none());
    }

    #[cfg(feature = "serde")]
    #[test]
    fn rotate_preserves_old_private_key_and_supports_rollback_and_serde() {
        let mut state = NodeState::generate();
        let original_pub = state.node_keys.public;

        // Steady-state JSON omits `old_node_private_key`.
        let steady_json = serde_json::to_string(&PersistState::from(&state)).unwrap();
        assert!(!steady_json.contains("old_node_private_key"));

        // Rotate twice without confirmation: original private key is preserved.
        state.rotate_node_key();
        state.rotate_node_key();
        assert_eq!(state.old_node_key, Some(original_pub));
        assert_eq!(
            state
                .old_node_private_key
                .as_ref()
                .map(NodePrivateKey::public_key),
            Some(original_pub)
        );

        // Persisted rotation state round-trips `old_node_private_key` across restart.
        let rotated_json = serde_json::to_string(&PersistState::from(&state)).unwrap();
        assert!(rotated_json.contains("old_node_private_key"));
        let reloaded_persist: PersistState = serde_json::from_str(&rotated_json).unwrap();
        let mut reloaded = NodeState::from(&reloaded_persist);

        // Rollback restores the original keypair and clears both rotation fields.
        assert!(reloaded.rollback_node_key());
        assert_eq!(reloaded.node_keys.public, original_pub);
        assert!(reloaded.old_node_key.is_none());
        assert!(reloaded.old_node_private_key.is_none());
        assert!(!reloaded.rollback_node_key());
    }
}
