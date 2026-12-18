//! Fuzzer for TS2021 inner RPC decoding (`WireRegisterRequest`, `WireMapRequest`), Headscale JSON
//! export, and `ControlState` registration / map-update handling.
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
    }
  ],
  "bootstrap_keys": [
    {
      "name": "fuzz-bk",
      "key_sha256": "sha256:6b2e749b2f5a0a07001616420d36597631308301062052126502576312041145",
      "tags": ["tag:edge"],
      "ephemeral": false
    }
  ],
  "acls": [{ "action": "accept", "src": ["*"], "dst": ["*:*"] }]
}"#;

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }

    let mut mk_bytes = [1u8; 32];
    let copy_len = data.len().min(32);
    mk_bytes[..copy_len].copy_from_slice(&data[..copy_len]);
    let client_mk = MachinePublicKey::from(mk_bytes);

    let payload = if data.len() > 32 { &data[32..] } else { data };

    if let Ok(reg_req) = serde_json::from_slice::<WireRegisterRequest>(payload)
        && let Ok(manifest) = TailnetManifest::parse_and_validate(BASE_MANIFEST)
        && let Ok(state) = ControlState::new(manifest, None)
    {
        let _ = state.handle_register(client_mk, reg_req);
    }

    if let Ok(map_req) = serde_json::from_slice::<WireMapRequest>(payload)
        && let Ok(manifest) = TailnetManifest::parse_and_validate(BASE_MANIFEST)
        && let Ok(state) = ControlState::new(manifest, None)
    {
        if let Ok(nid) = state.apply_map_update(client_mk, &map_req) {
            let mut seen = std::collections::BTreeSet::new();
            if let Some(resp) = state.build_map_response_for(nid, &mut seen) {
                let _ = encode_map_frame(&resp, false);
                let _ = encode_map_frame(&resp, true);
            }
        }
    }

    if let Ok(text) = core::str::from_utf8(payload) {
        let _ = export_from_headscale(text, None, None, "fuzz.example.net");
    }
});
