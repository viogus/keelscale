//! Fuzzer for `control-state.json` deserialization (`parse_persisted_state_bytes`) and startup
//! reconciliation against a validated `TailnetManifest` (`ControlState::new_with_loaded_state`).
#![no_main]

use keel_control::{
    manifest::TailnetManifest, persist::parse_persisted_state_bytes, state::ControlState,
};
use libfuzzer_sys::fuzz_target;

const BASE_MANIFEST: &str = r#"{
  "domain": "fuzz.example.net",
  "ipv4_pool": "100.64.0.0/24",
  "ipv6_pool": "fd7a:115c:a1e0::/48",
  "users": [{ "id": 1, "login_name": "admin@example.net" }],
  "tagOwners": { "tag:edge": ["admin@example.net"] },
  "nodes": [
    {
      "id": 1,
      "name": "pinned-a",
      "node_key": "nodekey:1111111111111111111111111111111111111111111111111111111111111111",
      "machine_key": "mkey:1111111111111111111111111111111111111111111111111111111111111111",
      "ipv4": "100.64.0.1",
      "tags": ["tag:edge"]
    },
    {
      "id": 2,
      "name": "unpinned-b",
      "node_key": "nodekey:2222222222222222222222222222222222222222222222222222222222222222",
      "ipv4": "100.64.0.2",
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
    if let Ok(parsed) = parse_persisted_state_bytes(data) {
        let reencoded =
            serde_json::to_vec(&parsed).expect("valid PersistedControlState must re-serialize");
        let reparsed = parse_persisted_state_bytes(&reencoded)
            .expect("re-serialized PersistedControlState must roundtrip");
        assert_eq!(parsed, reparsed);

        if parsed.dynamic_nodes.len() <= 64
            && let Ok(manifest) = TailnetManifest::parse_and_validate(BASE_MANIFEST)
        {
            let _ = ControlState::new_with_loaded_state(manifest, None, Some(parsed));
        }
    }
});
