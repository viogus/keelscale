//! Differential & robustness fuzzer for `strip_hujson`, `TailnetManifest::parse_and_validate`,
//! `check_manifest_with_summary`, and `parse_headscale_derp`.
#![no_main]

use keel_control::{
    manifest::{TailnetManifest, parse_headscale_derp, strip_hujson},
    policy::check_manifest_with_summary,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };

    // Differential oracle: every valid RFC 8259 JSON document must survive `strip_hujson`
    // semantically unchanged (string literals with `//`, `/*`, `*/`, `,}`, `\"`, `\\`, and
    // Unicode escapes must never be mutated).
    if let Ok(orig_val) = serde_json::from_str::<serde_json::Value>(text) {
        let stripped = strip_hujson(text)
            .expect("valid RFC 8259 JSON must never be rejected by strip_hujson");
        let after_val: serde_json::Value = serde_json::from_str(&stripped)
            .expect("strip_hujson output for valid JSON must remain valid JSON");
        assert_eq!(orig_val, after_val);
    } else {
        let _ = strip_hujson(text);
    }

    if let Ok(validated) = TailnetManifest::parse_and_validate(text)
        && validated.nodes.len() <= 32
        && validated.raw.tests.len() <= 16
    {
        let _ = check_manifest_with_summary(&validated);
    }

    let _ = parse_headscale_derp(text);
});
