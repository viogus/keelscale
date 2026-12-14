//! Control-plane streaming `MapResponse` / netmap frame decoder fuzz target: covers raw JSON,
//! multi-object JSON streams, zstd-compressed `MapResponse` frames (including zip-bomb and
//! window-size guards via `NetmapFrameDecoder`), `RegisterResponse`, and `DerpMap`.
#![no_main]

use std::cell::RefCell;

use libfuzzer_sys::fuzz_target;
use ts_control::NetmapFrameDecoder;
use ts_control_serde::{DerpMap, MapResponse, RegisterResponse};

thread_local! {
    static DECODER: RefCell<NetmapFrameDecoder> = RefCell::new(NetmapFrameDecoder::default());
}

fuzz_target!(|data: &[u8]| {
    let _ = serde_json::from_slice::<MapResponse<'_>>(data);

    for item in serde_json::Deserializer::from_slice(data)
        .into_iter::<MapResponse<'_>>()
        .take(16)
    {
        if item.is_err() {
            break;
        }
    }

    if data.len() <= 64 * 1024 {
        DECODER.with(|dec| {
            let mut dec = dec.borrow_mut();
            let _ = dec.state_update(data);
        });
    }

    let _ = serde_json::from_slice::<RegisterResponse<'_>>(data);
    if let Ok(derp_map) = serde_json::from_slice::<DerpMap<'_>>(data) {
        let _ = serde_json::to_vec(&derp_map);
    }
});
