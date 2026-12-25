// SPDX-License-Identifier: CC0-1.0

#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(l) = strata_zstream::nvlist::decode_xdr(data) {
        assert_eq!(strata_zstream::nvlist::decode_xdr(&strata_zstream::nvlist::encode_xdr(&l)).unwrap(), l);
    }
    if let Ok(l) = strata_zstream::nvlist::decode_native(data) {
        assert_eq!(strata_zstream::nvlist::decode_native(&strata_zstream::nvlist::encode_native(&l)).unwrap(), l);
    }
    let _ = strata_zstream::nvlist::decode_packed(data);
});
