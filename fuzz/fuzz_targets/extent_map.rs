// SPDX-License-Identifier: CC0-1.0

#![no_main]
use libfuzzer_sys::fuzz_target;
use strata_blockio::hash::canonical_hash;
use strata_svc::file_cbt::PersistedExtentMap;

fuzz_target!(|data: &[u8]| {
    if let Ok(map) = PersistedExtentMap::decode(data) {
        assert_eq!(map.encode().unwrap(), data);
    }
    // Also repair the trailing XXH3-128 checksum so fuzzing reaches body/extent parsing.
    if data.len() > 16 {
        let mut repaired = data.to_vec();
        let body_len = repaired.len() - 16;
        let sum = canonical_hash(&repaired[..body_len]);
        repaired[body_len..].copy_from_slice(&sum);
        if let Ok(map) = PersistedExtentMap::decode(&repaired) {
            assert_eq!(map.encode().unwrap(), repaired);
        }
    }
});
