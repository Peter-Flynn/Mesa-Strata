// SPDX-License-Identifier: CC0-1.0

#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = strata_proto::msg::decode(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = strata_proto::crypto::Ed25519PublicKey::parse(s);
        let _ = strata_proto::crypto::RestoreToken::parse(s);
    }
});
