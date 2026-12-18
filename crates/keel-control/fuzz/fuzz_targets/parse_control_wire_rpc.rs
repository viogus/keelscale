//! Fuzzer for TS2021 inner RPC decoding (`WireRegisterRequest`, `WireMapRequest`), Headscale JSON
//! export, and multi-step `ControlState` registration / map-update / `OldNodeKey` rotation /
//! `reload_manifest` state transitions with `assert_invariants()` bijection checks.
#![no_main]

use keel_control::{
    manifest::{TailnetManifest, export_from_headscale},
    state::ControlState,
    wire::{WireMapRequest, WireRegisterRequest, encode_map_frame},
};
use libfuzzer_sys::fuzz_target;
use ts_keys::MachinePublicKey;

const BASE_MANIFEST: &str = r#"{
  "domain": "fuzz.example.net",
  "ipv4_pool": "100.64.0.0/24",
  "users": [{ "id": 1, "login_name": "admin@example.net" }],
  "tagOwners": { "tag:edge": ["admin@example.net"] },
  "nodes": [
    {
      "id": 1,
      "name": "static-a",
      "node_key": "nodekey:1111111111111111111111111111111111111111111111111111111111111111",
      "machine_key": "mkey:1111111111111111111111111111111111111111111111111111111111111111",
      "ipv4": "100.64.0.1",
      "tags": ["tag:edge"]
    },
    {
      "id": 2,
      "name": "static-tofu",
      "node_key": "nodekey:2222222222222222222222222222222222222222222222222222222222222222",
      "ipv4": "100.64.0.2",
      "tags": ["tag:edge"]
    }
  ],
  "bootstrap_keys": [
    {
      "name": "fuzz-bk",
      "key_sha256": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      "tags": ["tag:edge"],
      "ephemeral": false
    },
    {
      "name": "fuzz-eph",
      "key_sha256": "sha256:60303ae22b998861bce3b28f33eec1be758a213c86c93c076dbe9f558c11c752",
      "tags": ["tag:edge"],
      "ephemeral": true
    }
  ],
  "acls": [{ "action": "accept", "src": ["*"], "dst": ["*:*"] }]
}"#;

const RELOAD_MANIFEST: &str = r#"{
  "domain": "fuzz.example.net",
  "ipv4_pool": "100.64.0.0/24",
  "users": [{ "id": 1, "login_name": "admin@example.net" }],
  "tagOwners": { "tag:edge": ["admin@example.net"] },
  "nodes": [
    {
      "id": 1,
      "name": "static-a",
      "node_key": "nodekey:1111111111111111111111111111111111111111111111111111111111111111",
      "ipv4": "100.64.0.1",
      "tags": ["tag:edge"]
    },
    {
      "id": 3,
      "name": "static-displaced",
      "node_key": "nodekey:3333333333333333333333333333333333333333333333333333333333333333",
      "ipv4": "100.64.0.3",
      "tags": ["tag:edge"]
    }
  ],
  "bootstrap_keys": [
    {
      "name": "fuzz-bk",
      "key_sha256": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      "tags": ["tag:edge"],
      "ephemeral": true
    }
  ],
  "acls": [{ "action": "accept", "src": ["*"], "dst": ["*:*"] }]
}"#;

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }

    let mut mk_bytes = [0x11u8; 32];
    let copy_len = data.len().min(32);
    mk_bytes[..copy_len].copy_from_slice(&data[..copy_len]);
    let default_mk = MachinePublicKey::from(mk_bytes);

    let payload = if data.len() > 32 { &data[32..] } else { data };

    let Ok(base_manifest) = TailnetManifest::parse_and_validate(BASE_MANIFEST) else {
        return;
    };
    let Ok(state) = ControlState::new(base_manifest, None) else {
        return;
    };

    // Drive up to 8 newline-delimited RPC/reload steps across a single persistent `ControlState`,
    // verifying `nodes <-> key_to_id` bijection and IPv4 uniqueness after every transition.
    for (idx, step) in payload.split(|&b| b == b'\n').take(8).enumerate() {
        if step.is_empty() {
            continue;
        }
        let step_mk = if idx % 2 == 0 {
            default_mk
        } else {
            MachinePublicKey::from([mk_bytes[0].wrapping_add(idx as u8); 32])
        };

        if step == b"RELOAD" {
            if let Ok(reloaded) = TailnetManifest::parse_and_validate(RELOAD_MANIFEST) {
                let _ = state.reload_manifest(reloaded);
            }
            state.assert_invariants();
            continue;
        }

        if let Ok(reg_req) = serde_json::from_slice::<WireRegisterRequest>(step) {
            let _ = state.handle_register(step_mk, reg_req);
            state.assert_invariants();
        }

        if let Ok(map_req) = serde_json::from_slice::<WireMapRequest>(step) {
            if map_req.stream {
                if let Ok((guard, _ping_rx, _rev_rx)) = state.open_map_session(step_mk, &map_req) {
                    let mut seen = std::collections::BTreeSet::new();
                    if let Some(resp) = state.build_map_response_for(guard.node_id(), &mut seen) {
                        let _ = encode_map_frame(&resp, false);
                    }
                    state.assert_invariants();
                    drop(guard);
                }
            } else if let Ok(nid) = state.apply_map_update(step_mk, &map_req) {
                let mut seen = std::collections::BTreeSet::new();
                if let Some(resp) = state.build_map_response_for(nid, &mut seen) {
                    let _ = encode_map_frame(&resp, false);
                    let _ = encode_map_frame(&resp, true);
                }
            }
            state.assert_invariants();
        }
    }

    if let Ok(text) = core::str::from_utf8(payload) {
        let _ = export_from_headscale(text, None, None, "fuzz.example.net");
    }
});
