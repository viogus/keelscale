//! TSMP (DiscoKeyAdvertisement, TailscaleRejectedHeader) and Geneve peer-relay header parser
//! fuzz target with parse -> marshal -> parse round-trip invariants.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ts_packet::{
    geneve::{GENEVE_FIXED_HEADER_LEN, GeneveHeader},
    tsmp::{DiscoKeyAdvertisement, MarshalError, TailscaleRejectedHeader},
};

fuzz_target!(|data: &[u8]| {
    if let Some(adv) = DiscoKeyAdvertisement::parse(data) {
        let _ = adv.key_is_zero();
        let wire = adv.marshal().expect("parsed src/dst share address family");
        assert_eq!(DiscoKeyAdvertisement::parse(&wire), Some(adv));
    }

    if let Some(hdr) = TailscaleRejectedHeader::parse(data) {
        if hdr.reason.is_zero() {
            assert_eq!(hdr.marshal(), Err(MarshalError::MissingRejectReason));
        } else {
            let wire = hdr.marshal().expect("parsed ip_src/ip_dst share family");
            assert_eq!(TailscaleRejectedHeader::parse(&wire), Some(hdr));
        }
    }

    if let Ok((gh, consumed)) = GeneveHeader::parse(data) {
        assert_eq!(consumed, GENEVE_FIXED_HEADER_LEN);
        assert!(gh.vni <= 0x00ff_ffff);
        assert_eq!(
            GeneveHeader::parse(&gh.encode()),
            Ok((gh, GENEVE_FIXED_HEADER_LEN))
        );
    }
});
