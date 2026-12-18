//! Fuzzer for `keel_control::server::parse_outer_h1_head` across single-buffer, incremental split,
//! and pipelined HTTP/1.1 header blocks.
#![no_main]

use keel_control::server::{MAX_HTTP_HEADER_BYTES, OuterH1ParseError, parse_outer_h1_head};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 32 * 1024 {
        return;
    }

    match parse_outer_h1_head(data) {
        Ok(Some(ref parsed)) => {
            assert!(parsed.header_end > 0 && parsed.header_end <= data.len());
            assert!(parsed.path.starts_with('/') || !parsed.path.is_empty());
        }
        Ok(None) => {
            assert!(data.len() < MAX_HTTP_HEADER_BYTES);
        }
        Err(OuterH1ParseError::HeadersTooLarge) => {
            assert!(data.len() >= MAX_HTTP_HEADER_BYTES);
        }
        Err(OuterH1ParseError::Malformed) => {}
    }

    // Exercise incremental chunked arrival and pipelined request draining.
    if !data.is_empty() {
        let split = usize::from(data[0]) % (data.len() + 1);
        if split < MAX_HTTP_HEADER_BYTES {
            let _ = parse_outer_h1_head(&data[..split]);
        }
        let mut rest = data;
        for _ in 0..16 {
            match parse_outer_h1_head(rest) {
                Ok(Some(head)) => {
                    rest = &rest[head.header_end..];
                    if rest.is_empty() {
                        break;
                    }
                }
                Ok(None) | Err(_) => break,
            }
        }
    }
});
