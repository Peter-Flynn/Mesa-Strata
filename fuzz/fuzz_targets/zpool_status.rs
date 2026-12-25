// SPDX-License-Identifier: CC0-1.0

#![no_main]
use libfuzzer_sys::fuzz_target;
use strata_zfs::real::parse_zpool_status_json;

fuzz_target!(|data: &[u8]| {
    let _ = parse_zpool_status_json("tank", data);
    if let Some(nul) = data.iter().position(|&b| b == 0)
        && let Ok(pool) = std::str::from_utf8(&data[..nul])
    {
        let _ = parse_zpool_status_json(pool, &data[nul + 1..]);
    }
});
