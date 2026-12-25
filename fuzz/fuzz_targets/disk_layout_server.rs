// SPDX-License-Identifier: CC0-1.0

#![no_main]
use libfuzzer_sys::fuzz_target;
use strata_zfsd::ops::parse_and_validate_layout;

fuzz_target!(|data: &[u8]| {
    let _ = parse_and_validate_layout(data);
});
