// SPDX-License-Identifier: CC0-1.0

#![no_main]
use libfuzzer_sys::fuzz_target;
use strata_disk::gpt::{build_gpt_tables, build_mbr_sector, parse_gpt_from_sectors, parse_mbr_sector};
use strata_disk::layout::DiskLayout;

fuzz_target!(|data: &[u8]| {
    if let Ok(layout) = DiskLayout::from_json_bytes(data) {
        let _ = layout.to_json_bytes();
    }

    const DEFAULT_DISK_BYTES: u64 = 64 * 1024 * 1024;
    for sector_size in [512u32, 4096u32] {
        if let Ok(mbr_layout) = parse_mbr_sector(sector_size, DEFAULT_DISK_BYTES, data) {
            let _ = build_mbr_sector(&mbr_layout);
        }

        let mid = data.len() / 2;
        if let Ok(gpt_layout) = parse_gpt_from_sectors(sector_size, DEFAULT_DISK_BYTES, &data[..mid], &data[mid..]) {
            let _ = build_gpt_tables(&gpt_layout, DEFAULT_DISK_BYTES);
        }
        if let Ok(gpt_layout) = parse_gpt_from_sectors(sector_size, DEFAULT_DISK_BYTES, data, data) {
            let _ = build_gpt_tables(&gpt_layout, DEFAULT_DISK_BYTES);
        }
    }
});
