// SPDX-License-Identifier: CC0-1.0

#![no_main]
use libfuzzer_sys::fuzz_target;
use strata_svc::opal_parse::parse_level0_discovery;

fuzz_target!(|data: &[u8]| {
    if let Ok(Some(state)) = parse_level0_discovery(data) {
        assert_eq!(state.should_refuse(), state.enabled || state.locked);
    }
});
