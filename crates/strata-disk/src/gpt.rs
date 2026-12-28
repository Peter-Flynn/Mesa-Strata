// SPDX-License-Identifier: CC0-1.0

//! Pure-Rust IEEE CRC32, UEFI GPT protective-MBR / header / partition-array serializer & parser,
//! MBR LBA-0 serializer & parser, target-disk compatibility checks, and fresh GUID generation.

use std::collections::BTreeSet;

use anyhow::{Context, bail, ensure};

use crate::layout::{
    DISK_LAYOUT_VERSION, DiskLayout, GPT_ENTRY_ARRAY_BYTES, GPT_ENTRY_COUNT, GPT_ENTRY_SIZE, GPT_MAX_NAME_UTF16_UNITS,
    MBR_BOOT_CODE_LEN, PartitionRecord, PartitionStyle, STRATA_CBT_STORE_TYPE_GUID, classify_gpt_role,
    classify_mbr_role, decode_mbr_boot_code, default_part_name, encode_mbr_boot_code, gpt_backup_reserved_sectors,
    gpt_entry_sectors, gpt_first_usable_lba, new_guid_v4, read_u16_le, read_u32_le, read_u64_le,
    valid_logical_sector_size,
};

const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
const GPT_REVISION_1_0: u32 = 0x0001_0000;
const GPT_HEADER_SIZE: u32 = 92;
const MAX_PARSED_GPT_ENTRIES: u32 = 1024;
const MAX_PARSED_GPT_ENTRY_SIZE: u32 = 4096;

const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = make_crc32_table();

pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc = (crc >> 8) ^ CRC32_TABLE[((crc ^ u32::from(b)) & 0xff) as usize];
    }
    !crc
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GptTables {
    pub protective_mbr: Vec<u8>,
    pub primary_header: Vec<u8>,
    pub primary_entries: Vec<u8>,
    pub backup_entries: Vec<u8>,
    pub backup_header: Vec<u8>,
    pub backup_entries_offset: u64,
    pub backup_header_offset: u64,
}

impl GptTables {
    pub fn primary_region(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(self.protective_mbr.len() + self.primary_header.len() + self.primary_entries.len());
        out.extend_from_slice(&self.protective_mbr);
        out.extend_from_slice(&self.primary_header);
        out.extend_from_slice(&self.primary_entries);
        out
    }

    pub fn backup_region(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.backup_entries.len() + self.backup_header.len());
        out.extend_from_slice(&self.backup_entries);
        out.extend_from_slice(&self.backup_header);
        out
    }
}

impl DiskLayout {
    pub fn required_min_disk_bytes(&self) -> anyhow::Result<u64> {
        self.validate()?;
        let sector = u64::from(self.logical_sector_size);
        let mut max_end = 0u64;
        for p in &self.partitions {
            max_end = max_end.max(p.end_offset()?);
        }
        match self.style {
            PartitionStyle::Gpt => {
                let backup_bytes = gpt_backup_reserved_sectors(self.logical_sector_size)
                    .checked_mul(sector)
                    .ok_or_else(|| anyhow::anyhow!("GPT backup reserved size overflow"))?;
                max_end
                    .checked_add(backup_bytes)
                    .ok_or_else(|| anyhow::anyhow!("required minimum GPT disk size overflow"))
            }
            PartitionStyle::Mbr => Ok(max_end),
        }
    }

    pub fn check_target_compatibility(
        &self,
        target_size_bytes: u64,
        target_logical_sector_size: u32,
    ) -> anyhow::Result<()> {
        self.validate()?;
        ensure!(
            target_logical_sector_size == self.logical_sector_size,
            "target logical sector size {target_logical_sector_size} does not match layout logical sector size {} (512e vs 4Kn mismatch)",
            self.logical_sector_size
        );
        let sector = u64::from(target_logical_sector_size);
        ensure!(
            target_size_bytes > 0 && target_size_bytes.is_multiple_of(sector),
            "target disk size {target_size_bytes} is not aligned to logical sector size {sector}"
        );
        let min_bytes = self.required_min_disk_bytes()?;
        ensure!(
            target_size_bytes >= min_bytes,
            "target disk ({target_size_bytes} bytes) is smaller than required layout minimum ({min_bytes} bytes)"
        );
        Ok(())
    }

    /// Clones this layout with CSPRNG-fresh disk and partition GUIDs (GPT) or a fresh non-zero
    /// MBR signature so a restored disk never collides with an untouched original disk.
    pub fn with_fresh_guids(&self) -> anyhow::Result<Self> {
        self.validate()?;
        let mut out = self.clone();
        match out.style {
            PartitionStyle::Gpt => {
                let old_disk = out.disk_guid;
                let fresh_disk = loop {
                    let g = new_guid_v4()?;
                    if Some(g) != old_disk {
                        break g;
                    }
                };
                out.disk_guid = Some(fresh_disk);

                let mut used = BTreeSet::new();
                used.insert(fresh_disk);
                for p in &mut out.partitions {
                    let old_part = p.gpt_part_guid;
                    let fresh_part = loop {
                        let g = new_guid_v4()?;
                        if Some(g) != old_part && used.insert(g) {
                            break g;
                        }
                    };
                    p.gpt_part_guid = Some(fresh_part);
                }
            }
            PartitionStyle::Mbr => {
                let old_sig = out.mbr_signature;
                let mut raw = [0u8; 4];
                let fresh_sig = loop {
                    getrandom::fill(&mut raw)
                        .map_err(|e| anyhow::anyhow!("CSPRNG failure generating MBR signature: {e}"))?;
                    let v = u32::from_le_bytes(raw);
                    if v != 0 && Some(v) != old_sig {
                        break v;
                    }
                };
                out.mbr_signature = Some(fresh_sig);
            }
        }
        out.validate()?;
        Ok(out)
    }
}

fn build_protective_mbr(logical_sector_size: u32, total_sectors: u64) -> Vec<u8> {
    let mut sector = vec![0u8; logical_sector_size as usize];
    let num_sectors = total_sectors.saturating_sub(1).min(u64::from(u32::MAX)) as u32;
    let entry = &mut sector[446..462];
    entry[0] = 0x00;
    entry[1..4].copy_from_slice(&[0x00, 0x02, 0x00]);
    entry[4] = 0xee;
    entry[5..8].copy_from_slice(&[0xff, 0xff, 0xff]);
    entry[8..12].copy_from_slice(&1u32.to_le_bytes());
    entry[12..16].copy_from_slice(&num_sectors.to_le_bytes());
    sector[510] = 0x55;
    sector[511] = 0xaa;
    sector
}

#[allow(clippy::too_many_arguments)]
fn build_gpt_header(
    logical_sector_size: u32,
    my_lba: u64,
    alternate_lba: u64,
    first_usable_lba: u64,
    last_usable_lba: u64,
    disk_guid: [u8; 16],
    partition_entry_lba: u64,
    entries_crc: u32,
) -> Vec<u8> {
    let mut hdr = vec![0u8; logical_sector_size as usize];
    hdr[0..8].copy_from_slice(GPT_SIGNATURE);
    hdr[8..12].copy_from_slice(&GPT_REVISION_1_0.to_le_bytes());
    hdr[12..16].copy_from_slice(&GPT_HEADER_SIZE.to_le_bytes());
    // Bytes 16..20 are HeaderCRC32 (left zero while computing CRC) and 20..24 are Reserved (0).
    hdr[24..32].copy_from_slice(&my_lba.to_le_bytes());
    hdr[32..40].copy_from_slice(&alternate_lba.to_le_bytes());
    hdr[40..48].copy_from_slice(&first_usable_lba.to_le_bytes());
    hdr[48..56].copy_from_slice(&last_usable_lba.to_le_bytes());
    hdr[56..72].copy_from_slice(&disk_guid);
    hdr[72..80].copy_from_slice(&partition_entry_lba.to_le_bytes());
    hdr[80..84].copy_from_slice(&GPT_ENTRY_COUNT.to_le_bytes());
    hdr[84..88].copy_from_slice(&GPT_ENTRY_SIZE.to_le_bytes());
    hdr[88..92].copy_from_slice(&entries_crc.to_le_bytes());
    let header_crc = crc32_ieee(&hdr[..GPT_HEADER_SIZE as usize]);
    hdr[16..20].copy_from_slice(&header_crc.to_le_bytes());
    hdr
}

pub fn build_gpt_tables(layout: &DiskLayout, target_disk_bytes: u64) -> anyhow::Result<GptTables> {
    ensure!(layout.style == PartitionStyle::Gpt, "build_gpt_tables requires a GPT layout");
    layout.check_target_compatibility(target_disk_bytes, layout.logical_sector_size)?;

    let sector = u64::from(layout.logical_sector_size);
    let target_sectors = target_disk_bytes / sector;
    let entry_sectors = gpt_entry_sectors(layout.logical_sector_size);
    let first_usable_lba = gpt_first_usable_lba(layout.logical_sector_size);
    let alternate_lba = target_sectors - 1;
    let backup_entries_lba = alternate_lba - entry_sectors;
    // UEFI `LastUsableLBA` is inclusive: the sector immediately preceding `backup_entries_lba`.
    let last_usable_lba = backup_entries_lba - 1;
    let disk_guid = layout.disk_guid.ok_or_else(|| anyhow::anyhow!("GPT layout missing diskGuid"))?;

    let entry_area_bytes = (entry_sectors * sector) as usize;
    let mut entries = vec![0u8; entry_area_bytes];
    for p in &layout.partitions {
        let slot = (p.partition_number - 1) as usize;
        let off = slot * (GPT_ENTRY_SIZE as usize);
        let type_guid = p.gpt_type_guid.ok_or_else(|| anyhow::anyhow!("missing gptTypeGuid"))?;
        let part_guid = p.gpt_part_guid.ok_or_else(|| anyhow::anyhow!("missing gptPartGuid"))?;
        let start_lba = p.start_offset / sector;
        let end_lba = (p.start_offset + p.length_bytes) / sector - 1;
        ensure!(
            start_lba >= first_usable_lba && end_lba <= last_usable_lba,
            "partition {:?} LBAs {start_lba}..={end_lba} outside target usable LBAs {first_usable_lba}..={last_usable_lba}",
            p.part_name
        );

        let e = &mut entries[off..off + GPT_ENTRY_SIZE as usize];
        e[0..16].copy_from_slice(&type_guid);
        e[16..32].copy_from_slice(&part_guid);
        e[32..40].copy_from_slice(&start_lba.to_le_bytes());
        e[40..48].copy_from_slice(&end_lba.to_le_bytes());
        e[48..56].copy_from_slice(&p.gpt_attributes.to_le_bytes());
        for (i, unit) in p.gpt_name.encode_utf16().take(GPT_MAX_NAME_UTF16_UNITS).enumerate() {
            let n_off = 56 + i * 2;
            e[n_off..n_off + 2].copy_from_slice(&unit.to_le_bytes());
        }
    }

    // UEFI defines PartitionEntryArrayCRC32 strictly over `NumberOfPartitionEntries * SizeOfPartitionEntry`.
    let entries_crc = crc32_ieee(&entries[..GPT_ENTRY_ARRAY_BYTES as usize]);
    let protective_mbr = build_protective_mbr(layout.logical_sector_size, target_sectors);
    let primary_header = build_gpt_header(
        layout.logical_sector_size,
        1,
        alternate_lba,
        first_usable_lba,
        last_usable_lba,
        disk_guid,
        2,
        entries_crc,
    );
    let backup_header = build_gpt_header(
        layout.logical_sector_size,
        alternate_lba,
        1,
        first_usable_lba,
        last_usable_lba,
        disk_guid,
        backup_entries_lba,
        entries_crc,
    );
    let backup_entries = entries.clone();

    Ok(GptTables {
        protective_mbr,
        primary_header,
        primary_entries: entries,
        backup_entries,
        backup_header,
        backup_entries_offset: backup_entries_lba * sector,
        backup_header_offset: alternate_lba * sector,
    })
}

#[derive(Debug)]
struct ParsedGptHeader {
    my_lba: u64,
    alternate_lba: u64,
    first_usable_lba: u64,
    last_usable_lba: u64,
    disk_guid: [u8; 16],
    partition_entry_lba: u64,
    num_entries: u32,
    entry_size: u32,
    entries_crc: u32,
}

fn parse_gpt_header_sector(sector_bytes: &[u8], label: &str) -> anyhow::Result<ParsedGptHeader> {
    ensure!(sector_bytes.len() >= GPT_HEADER_SIZE as usize, "{label}: sector shorter than {GPT_HEADER_SIZE} bytes");
    ensure!(&sector_bytes[0..8] == GPT_SIGNATURE, "{label}: missing EFI PART signature");
    let header_size = read_u32_le(sector_bytes, 12);
    ensure!(
        header_size >= GPT_HEADER_SIZE && (header_size as usize) <= sector_bytes.len(),
        "{label}: invalid HeaderSize {header_size}"
    );
    let reserved = read_u32_le(sector_bytes, 20);
    ensure!(reserved == 0, "{label}: non-zero Reserved field 0x{reserved:08x}");

    let stored_crc = read_u32_le(sector_bytes, 16);
    let mut tmp = sector_bytes[..header_size as usize].to_vec();
    tmp[16..20].fill(0);
    let calc_crc = crc32_ieee(&tmp);
    ensure!(calc_crc == stored_crc, "{label}: HeaderCRC32 mismatch (stored 0x{stored_crc:08x}, calc 0x{calc_crc:08x})");

    let mut disk_guid = [0u8; 16];
    disk_guid.copy_from_slice(&sector_bytes[56..72]);

    let num_entries = read_u32_le(sector_bytes, 80);
    let entry_size = read_u32_le(sector_bytes, 84);
    ensure!(
        (1..=MAX_PARSED_GPT_ENTRIES).contains(&num_entries),
        "{label}: invalid NumberOfPartitionEntries {num_entries}"
    );
    ensure!(
        (GPT_ENTRY_SIZE..=MAX_PARSED_GPT_ENTRY_SIZE).contains(&entry_size) && entry_size.is_multiple_of(GPT_ENTRY_SIZE),
        "{label}: invalid SizeOfPartitionEntry {entry_size}"
    );

    Ok(ParsedGptHeader {
        my_lba: read_u64_le(sector_bytes, 24),
        alternate_lba: read_u64_le(sector_bytes, 32),
        first_usable_lba: read_u64_le(sector_bytes, 40),
        last_usable_lba: read_u64_le(sector_bytes, 48),
        disk_guid,
        partition_entry_lba: read_u64_le(sector_bytes, 72),
        num_entries,
        entry_size,
        entries_crc: read_u32_le(sector_bytes, 88),
    })
}

pub fn parse_gpt_from_sectors(
    sector_size: u32,
    disk_size: u64,
    primary_area: &[u8],
    backup_area: &[u8],
) -> anyhow::Result<DiskLayout> {
    ensure!(valid_logical_sector_size(sector_size), "invalid logical sector size {sector_size}");
    let sector = u64::from(sector_size);
    let sector_u = sector_size as usize;
    ensure!(disk_size > 0 && disk_size.is_multiple_of(sector), "disk_size {disk_size} not aligned to {sector}");
    let total_sectors = disk_size / sector;
    ensure!(total_sectors >= 6, "disk too small ({total_sectors} sectors) for GPT");

    let two_sectors = sector_u.checked_mul(2).ok_or_else(|| anyhow::anyhow!("sector size overflow"))?;
    ensure!(primary_area.len() >= two_sectors, "primary GPT area too short ({} bytes)", primary_area.len());
    ensure!(backup_area.len() >= sector_u, "backup GPT area too short ({} bytes)", backup_area.len());

    // Verify LBA 0 protective MBR signature and presence of a 0xEE partition entry.
    ensure!(primary_area[510] == 0x55 && primary_area[511] == 0xaa, "LBA 0 missing MBR boot signature 0x55AA");
    let has_protective = (0..4).any(|slot| primary_area[446 + slot * 16 + 4] == 0xee);
    ensure!(has_protective, "LBA 0 is not a GPT protective MBR (missing 0xEE partition entry)");

    let pri = parse_gpt_header_sector(&primary_area[sector_u..two_sectors], "primary GPT")?;
    ensure!(pri.my_lba == 1, "primary GPT MyLBA {} != 1", pri.my_lba);
    ensure!(
        pri.alternate_lba == total_sectors - 1,
        "primary GPT AlternateLBA {} != {}",
        pri.alternate_lba,
        total_sectors - 1
    );
    ensure!(pri.partition_entry_lba == 2, "primary GPT PartitionEntryLBA {} != 2", pri.partition_entry_lba);

    let array_bytes_u64 = u64::from(pri.num_entries)
        .checked_mul(u64::from(pri.entry_size))
        .ok_or_else(|| anyhow::anyhow!("GPT entry array size overflow"))?;
    let array_bytes = usize::try_from(array_bytes_u64).map_err(|_| anyhow::anyhow!("GPT entry array size overflow"))?;
    let entry_sectors = array_bytes_u64.div_ceil(sector);
    let min_first_usable =
        2u64.checked_add(entry_sectors).ok_or_else(|| anyhow::anyhow!("GPT first usable LBA overflow"))?;
    let backup_entries_lba = (total_sectors - 1)
        .checked_sub(entry_sectors)
        .ok_or_else(|| anyhow::anyhow!("disk too small for backup GPT entry array"))?;
    ensure!(
        pri.first_usable_lba >= min_first_usable
            && pri.last_usable_lba < backup_entries_lba
            && pri.first_usable_lba <= pri.last_usable_lba,
        "primary GPT usable LBA range {}..={} conflicts with GPT metadata (min {min_first_usable}, backup starts {backup_entries_lba})",
        pri.first_usable_lba,
        pri.last_usable_lba
    );

    let pri_entries_end =
        two_sectors.checked_add(array_bytes).ok_or_else(|| anyhow::anyhow!("primary GPT array offset overflow"))?;
    ensure!(
        primary_area.len() >= pri_entries_end,
        "primary GPT area ({} bytes) does not cover partition entry array ({pri_entries_end} bytes)",
        primary_area.len()
    );
    let pri_entries = &primary_area[two_sectors..pri_entries_end];
    let calc_pri_entries_crc = crc32_ieee(pri_entries);
    ensure!(
        calc_pri_entries_crc == pri.entries_crc,
        "primary GPT PartitionEntryArrayCRC32 mismatch (stored 0x{:08x}, calc 0x{calc_pri_entries_crc:08x})",
        pri.entries_crc
    );

    let bkp_hdr_off = backup_area.len() - sector_u;
    let bkp = parse_gpt_header_sector(&backup_area[bkp_hdr_off..], "backup GPT")?;
    ensure!(bkp.my_lba == total_sectors - 1, "backup GPT MyLBA {} != {}", bkp.my_lba, total_sectors - 1);
    ensure!(bkp.alternate_lba == 1, "backup GPT AlternateLBA {} != 1", bkp.alternate_lba);
    ensure!(
        bkp.disk_guid == pri.disk_guid
            && bkp.first_usable_lba == pri.first_usable_lba
            && bkp.last_usable_lba == pri.last_usable_lba
            && bkp.num_entries == pri.num_entries
            && bkp.entry_size == pri.entry_size
            && bkp.entries_crc == pri.entries_crc,
        "backup GPT header metadata does not match primary GPT header"
    );
    ensure!(
        bkp.partition_entry_lba == backup_entries_lba,
        "backup GPT PartitionEntryLBA {} != expected {backup_entries_lba}",
        bkp.partition_entry_lba
    );

    let entry_area_bytes = usize::try_from(
        entry_sectors.checked_mul(sector).ok_or_else(|| anyhow::anyhow!("backup entry area overflow"))?,
    )
    .map_err(|_| anyhow::anyhow!("backup entry area overflow"))?;
    let bkp_entries_off = bkp_hdr_off.checked_sub(entry_area_bytes).ok_or_else(|| {
        anyhow::anyhow!(
            "backup GPT area ({} bytes) too short for backup entries ({entry_area_bytes}) + header ({sector_u})",
            backup_area.len()
        )
    })?;
    let bkp_entries = &backup_area[bkp_entries_off..bkp_entries_off + array_bytes];
    let calc_bkp_entries_crc = crc32_ieee(bkp_entries);
    ensure!(
        calc_bkp_entries_crc == bkp.entries_crc,
        "backup GPT PartitionEntryArrayCRC32 mismatch (stored 0x{:08x}, calc 0x{calc_bkp_entries_crc:08x})",
        bkp.entries_crc
    );
    ensure!(bkp_entries == pri_entries, "backup GPT partition entry array differs from primary array");

    let entry_stride = pri.entry_size as usize;
    let mut partitions = Vec::new();
    for i in 0..(pri.num_entries as usize) {
        let e = &pri_entries[i * entry_stride..i * entry_stride + GPT_ENTRY_SIZE as usize];
        let mut type_guid = [0u8; 16];
        type_guid.copy_from_slice(&e[0..16]);
        if type_guid == [0u8; 16] {
            continue;
        }
        let mut part_guid = [0u8; 16];
        part_guid.copy_from_slice(&e[16..32]);
        let start_lba = read_u64_le(e, 32);
        let end_lba = read_u64_le(e, 40);
        ensure!(
            start_lba >= pri.first_usable_lba && end_lba <= pri.last_usable_lba && start_lba <= end_lba,
            "GPT partition slot {} LBAs {start_lba}..={end_lba} outside usable range {}..={}",
            i + 1,
            pri.first_usable_lba,
            pri.last_usable_lba
        );
        let len_lba = end_lba
            .checked_sub(start_lba)
            .and_then(|d| d.checked_add(1))
            .ok_or_else(|| anyhow::anyhow!("GPT partition slot {} LBA count overflow", i + 1))?;
        let start_offset =
            start_lba.checked_mul(sector).ok_or_else(|| anyhow::anyhow!("GPT partition start_offset overflow"))?;
        let length_bytes =
            len_lba.checked_mul(sector).ok_or_else(|| anyhow::anyhow!("GPT partition length_bytes overflow"))?;
        let attributes = read_u64_le(e, 48);

        let mut units = [0u16; GPT_MAX_NAME_UTF16_UNITS];
        for (idx, u) in units.iter_mut().enumerate() {
            *u = read_u16_le(e, 56 + idx * 2);
        }
        let nul_pos = units.iter().position(|&c| c == 0).unwrap_or(units.len());
        let gpt_name = String::from_utf16_lossy(&units[..nul_pos]);

        let partition_number = (i + 1) as u32;
        let role = classify_gpt_role(type_guid, false);
        partitions.push(PartitionRecord {
            part_name: default_part_name(partition_number, role),
            partition_number,
            role,
            start_offset,
            length_bytes,
            filesystem: None,
            gpt_type_guid: Some(type_guid),
            gpt_part_guid: Some(part_guid),
            gpt_attributes: attributes,
            gpt_name,
            mbr_type: None,
            mbr_bootable: false,
            backup_volume_guid: None,
        });
    }

    let layout = DiskLayout {
        version: DISK_LAYOUT_VERSION,
        style: PartitionStyle::Gpt,
        disk_size_bytes: disk_size,
        logical_sector_size: sector_size,
        physical_sector_size: sector_size,
        disk_guid: Some(pri.disk_guid),
        mbr_signature: None,
        mbr_boot_code_hex: None,
        was_dynamic_system_disk: false,
        partitions,
    };
    layout.validate()?;
    Ok(layout)
}

pub fn build_mbr_sector(layout: &DiskLayout) -> anyhow::Result<Vec<u8>> {
    ensure!(layout.style == PartitionStyle::Mbr, "build_mbr_sector requires an MBR layout");
    layout.validate()?;

    let sector = u64::from(layout.logical_sector_size);
    let mut buf = vec![0u8; layout.logical_sector_size as usize];
    if let Some(hex) = &layout.mbr_boot_code_hex {
        let boot_code = decode_mbr_boot_code(hex)?;
        buf[..MBR_BOOT_CODE_LEN].copy_from_slice(&boot_code);
    }
    let sig = layout.mbr_signature.ok_or_else(|| anyhow::anyhow!("MBR layout missing mbrSignature"))?;
    buf[440..444].copy_from_slice(&sig.to_le_bytes());

    for p in &layout.partitions {
        let slot = (p.partition_number - 1) as usize;
        let off = 446 + slot * 16;
        let start_lba = u32::try_from(p.start_offset / sector)
            .map_err(|_| anyhow::anyhow!("MBR partition {:?} start LBA overflows u32", p.part_name))?;
        let len_lba = u32::try_from(p.length_bytes / sector)
            .map_err(|_| anyhow::anyhow!("MBR partition {:?} length LBA overflows u32", p.part_name))?;
        let part_type = p.mbr_type.ok_or_else(|| anyhow::anyhow!("MBR partition missing mbrType"))?;

        let entry = &mut buf[off..off + 16];
        entry[0] = if p.mbr_bootable { 0x80 } else { 0x00 };
        entry[1..4].copy_from_slice(&[0xfe, 0xff, 0xff]);
        entry[4] = part_type;
        entry[5..8].copy_from_slice(&[0xfe, 0xff, 0xff]);
        entry[8..12].copy_from_slice(&start_lba.to_le_bytes());
        entry[12..16].copy_from_slice(&len_lba.to_le_bytes());
    }

    buf[510] = 0x55;
    buf[511] = 0xaa;
    Ok(buf)
}

pub fn parse_mbr_sector(sector_size: u32, disk_size: u64, lba0: &[u8]) -> anyhow::Result<DiskLayout> {
    ensure!(valid_logical_sector_size(sector_size), "invalid logical sector size {sector_size}");
    let sector = u64::from(sector_size);
    ensure!(disk_size > 0 && disk_size.is_multiple_of(sector), "disk_size {disk_size} not aligned to {sector}");
    ensure!(lba0.len() >= sector_size as usize, "MBR LBA 0 shorter than sector size {sector_size}");
    ensure!(lba0[510] == 0x55 && lba0[511] == 0xaa, "LBA 0 missing MBR boot signature 0x55AA");

    let boot_code: [u8; MBR_BOOT_CODE_LEN] = lba0[..MBR_BOOT_CODE_LEN].try_into().expect("440 bytes");
    let mbr_boot_code_hex =
        if boot_code.iter().any(|&b| b != 0) { Some(encode_mbr_boot_code(&boot_code)) } else { None };
    let mbr_signature = read_u32_le(lba0, 440);
    let mut partitions = Vec::new();
    for slot in 0..4usize {
        let entry = &lba0[446 + slot * 16..446 + (slot + 1) * 16];
        let boot_flag = entry[0];
        let part_type = entry[4];
        if part_type == 0 {
            continue;
        }
        if part_type == 0xee {
            bail!("LBA 0 is a GPT protective MBR (type 0xEE), not an MBR partition table");
        }
        if matches!(part_type, 0x05 | 0x0f | 0x85) {
            bail!("MBR slot {} uses unsupported extended partition type 0x{part_type:02x}", slot + 1);
        }
        ensure!(
            boot_flag == 0x00 || boot_flag == 0x80,
            "MBR slot {} has invalid boot indicator 0x{boot_flag:02x}",
            slot + 1
        );
        let start_lba = u64::from(read_u32_le(entry, 8));
        let num_sectors = u64::from(read_u32_le(entry, 12));
        let start_offset = start_lba.checked_mul(sector).ok_or_else(|| anyhow::anyhow!("MBR start_offset overflow"))?;
        let length_bytes =
            num_sectors.checked_mul(sector).ok_or_else(|| anyhow::anyhow!("MBR length_bytes overflow"))?;
        let partition_number = (slot + 1) as u32;
        let role = classify_mbr_role(part_type, false);
        partitions.push(PartitionRecord {
            part_name: default_part_name(partition_number, role),
            partition_number,
            role,
            start_offset,
            length_bytes,
            filesystem: None,
            gpt_type_guid: None,
            gpt_part_guid: None,
            gpt_attributes: 0,
            gpt_name: String::new(),
            mbr_type: Some(part_type),
            mbr_bootable: boot_flag == 0x80,
            backup_volume_guid: None,
        });
    }

    let layout = DiskLayout {
        version: DISK_LAYOUT_VERSION,
        style: PartitionStyle::Mbr,
        disk_size_bytes: disk_size,
        logical_sector_size: sector_size,
        physical_sector_size: sector_size,
        disk_guid: None,
        mbr_signature: Some(mbr_signature),
        mbr_boot_code_hex,
        was_dynamic_system_disk: false,
        partitions,
    };
    layout.validate()?;
    Ok(layout)
}

pub fn read_partition_layout<E: Into<anyhow::Error>>(
    logical_sector_size: u32,
    disk_size_bytes: u64,
    mut read_exact_at: impl FnMut(u64, &mut [u8]) -> Result<(), E>,
) -> anyhow::Result<DiskLayout> {
    ensure!(valid_logical_sector_size(logical_sector_size), "invalid logical sector size {logical_sector_size}");
    let sector = u64::from(logical_sector_size);
    let sector_u = logical_sector_size as usize;
    ensure!(
        disk_size_bytes > 0 && disk_size_bytes.is_multiple_of(sector),
        "disk_size {disk_size_bytes} not aligned to {sector}"
    );

    let two_sectors = sector.checked_mul(2).ok_or_else(|| anyhow::anyhow!("sector size overflow"))?;
    let head_len = if disk_size_bytes >= two_sectors { 2 * sector_u } else { sector_u };
    let mut head = vec![0u8; head_len];
    read_exact_at(0, &mut head).map_err(Into::into).context("reading primary partition table header")?;

    let has_protective =
        head.len() >= 512 && head[510] == 0x55 && head[511] == 0xaa && (0..4).any(|s| head[446 + s * 16 + 4] == 0xee);
    if !has_protective {
        return parse_mbr_sector(logical_sector_size, disk_size_bytes, &head);
    }
    ensure!(head.len() >= 2 * sector_u, "disk too small ({disk_size_bytes} bytes) for primary GPT header");

    let pri_hdr = parse_gpt_header_sector(&head[sector_u..2 * sector_u], "primary GPT")?;
    let max_array_bytes = u64::from(MAX_PARSED_GPT_ENTRIES) * u64::from(MAX_PARSED_GPT_ENTRY_SIZE);
    let array_bytes = u64::from(pri_hdr.num_entries)
        .checked_mul(u64::from(pri_hdr.entry_size))
        .ok_or_else(|| anyhow::anyhow!("GPT entry array size overflow"))?;
    ensure!(
        array_bytes <= max_array_bytes,
        "GPT entry array ({array_bytes} bytes) exceeds maximum ({max_array_bytes} bytes)"
    );
    let entry_area_bytes = array_bytes
        .div_ceil(sector)
        .checked_mul(sector)
        .ok_or_else(|| anyhow::anyhow!("GPT entry area byte size overflow"))?;

    let pri_total_u64 =
        two_sectors.checked_add(entry_area_bytes).ok_or_else(|| anyhow::anyhow!("primary GPT region size overflow"))?;
    let bkp_total_u64 =
        entry_area_bytes.checked_add(sector).ok_or_else(|| anyhow::anyhow!("backup GPT region size overflow"))?;
    ensure!(
        pri_total_u64 <= disk_size_bytes && bkp_total_u64 <= disk_size_bytes,
        "disk ({disk_size_bytes} bytes) too small for GPT metadata (primary={pri_total_u64}, backup={bkp_total_u64})"
    );

    let pri_total = usize::try_from(pri_total_u64).map_err(|_| anyhow::anyhow!("primary GPT region overflow"))?;
    let bkp_total = usize::try_from(bkp_total_u64).map_err(|_| anyhow::anyhow!("backup GPT region overflow"))?;

    let mut pri = vec![0u8; pri_total];
    pri[..2 * sector_u].copy_from_slice(&head);
    read_exact_at(two_sectors, &mut pri[2 * sector_u..])
        .map_err(Into::into)
        .context("reading primary GPT partition entry array")?;

    let mut bkp = vec![0u8; bkp_total];
    let bkp_off = disk_size_bytes - bkp_total_u64;
    read_exact_at(bkp_off, &mut bkp).map_err(Into::into).context("reading backup GPT sectors")?;

    parse_gpt_from_sectors(logical_sector_size, disk_size_bytes, &pri, &bkp)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GptCbtStorePartition {
    pub partition_number: u32,
    pub start_offset: u64,
    pub length_bytes: u64,
    pub partition_guid: [u8; 16],
}

fn try_scan_gpt_cbt_stores_for_header<E: Into<anyhow::Error>>(
    hdr_sector: &[u8],
    label: &str,
    expected_my_lba: u64,
    logical_sector_size: u32,
    disk_size_bytes: u64,
    read_exact_at: &mut impl FnMut(u64, &mut [u8]) -> Result<(), E>,
) -> Result<Result<Vec<GptCbtStorePartition>, anyhow::Error>, anyhow::Error> {
    let sector = u64::from(logical_sector_size);
    let total_sectors = disk_size_bytes / sector;

    let hdr = match parse_gpt_header_sector(hdr_sector, label) {
        Ok(h) => h,
        Err(e) => return Ok(Err(e)),
    };
    if hdr.my_lba != expected_my_lba {
        return Ok(Err(anyhow::anyhow!("{label}: MyLBA {} != expected {expected_my_lba}", hdr.my_lba)));
    }
    if hdr.first_usable_lba < 2 || hdr.first_usable_lba > hdr.last_usable_lba || hdr.last_usable_lba >= total_sectors {
        return Ok(Err(anyhow::anyhow!(
            "{label}: invalid usable LBA range {}..={} for {total_sectors} sectors",
            hdr.first_usable_lba,
            hdr.last_usable_lba
        )));
    }

    let max_array_bytes = u64::from(MAX_PARSED_GPT_ENTRIES) * u64::from(MAX_PARSED_GPT_ENTRY_SIZE);
    let Some(array_bytes_u64) = u64::from(hdr.num_entries).checked_mul(u64::from(hdr.entry_size)) else {
        return Ok(Err(anyhow::anyhow!("{label}: entry array size overflow")));
    };
    if array_bytes_u64 == 0 || array_bytes_u64 > max_array_bytes {
        return Ok(Err(anyhow::anyhow!("{label}: entry array size {array_bytes_u64} out of bounds")));
    }
    let Ok(array_bytes) = usize::try_from(array_bytes_u64) else {
        return Ok(Err(anyhow::anyhow!("{label}: entry array size exceeds usize")));
    };

    let entry_sectors = array_bytes_u64.div_ceil(sector);
    let Some(entry_end_lba) = hdr.partition_entry_lba.checked_add(entry_sectors) else {
        return Ok(Err(anyhow::anyhow!("{label}: PartitionEntryLBA end overflow")));
    };
    if hdr.partition_entry_lba < 2
        || entry_end_lba > total_sectors
        || (hdr.partition_entry_lba <= expected_my_lba && expected_my_lba < entry_end_lba)
    {
        return Ok(Err(anyhow::anyhow!(
            "{label}: PartitionEntryLBA {} ({entry_sectors} sectors) out of bounds for {total_sectors} sectors",
            hdr.partition_entry_lba
        )));
    }
    let Some(array_off) = hdr.partition_entry_lba.checked_mul(sector) else {
        return Ok(Err(anyhow::anyhow!("{label}: PartitionEntryLBA byte offset overflow")));
    };
    let Some(entry_area_bytes_u64) = entry_sectors.checked_mul(sector) else {
        return Ok(Err(anyhow::anyhow!("{label}: entry area byte size overflow")));
    };
    let Ok(entry_area_bytes) = usize::try_from(entry_area_bytes_u64) else {
        return Ok(Err(anyhow::anyhow!("{label}: entry area size exceeds usize")));
    };
    if array_off.checked_add(entry_area_bytes_u64).is_none_or(|end| end > disk_size_bytes) {
        return Ok(Err(anyhow::anyhow!("{label}: entry array exceeds disk size {disk_size_bytes}")));
    }

    let mut entry_buf = vec![0u8; entry_area_bytes];
    read_exact_at(array_off, &mut entry_buf)
        .map_err(Into::into)
        .with_context(|| format!("reading {label} partition entry array"))?;

    let entries = &entry_buf[..array_bytes];
    let calc_crc = crc32_ieee(entries);
    if calc_crc != hdr.entries_crc {
        return Ok(Err(anyhow::anyhow!(
            "{label}: PartitionEntryArrayCRC32 mismatch (stored 0x{:08x}, calc 0x{calc_crc:08x})",
            hdr.entries_crc
        )));
    }

    let entry_stride = hdr.entry_size as usize;
    let mut out = Vec::new();
    for i in 0..(hdr.num_entries as usize) {
        let e = &entries[i * entry_stride..i * entry_stride + GPT_ENTRY_SIZE as usize];
        if e[0..16] != STRATA_CBT_STORE_TYPE_GUID {
            continue;
        }
        let start_lba = read_u64_le(e, 32);
        let end_lba = read_u64_le(e, 40);
        if start_lba < 2 || start_lba > end_lba {
            continue;
        }
        let Some(len_lba) = end_lba.checked_sub(start_lba).and_then(|d| d.checked_add(1)) else {
            continue;
        };
        let Some(start_offset) = start_lba.checked_mul(sector) else {
            continue;
        };
        let Some(length_bytes) = len_lba.checked_mul(sector) else {
            continue;
        };
        if length_bytes == 0 || start_offset.checked_add(length_bytes).is_none_or(|end| end > disk_size_bytes) {
            continue;
        }
        let mut partition_guid = [0u8; 16];
        partition_guid.copy_from_slice(&e[16..32]);
        out.push(GptCbtStorePartition { partition_number: (i + 1) as u32, start_offset, length_bytes, partition_guid });
    }
    Ok(Ok(out))
}

// UEFI §5.3.2-tolerant GPT scanner strictly for offline `StrataCbtStore` discovery: validates
// primary GPT at LBA 1 without requiring `alternate_lba == total_sectors - 1`, matching backup
// GPT, or full `DiskLayout::validate()` invariants, and falls back to the backup GPT at
// `total_sectors - 1` if primary validation fails.
pub fn scan_gpt_cbt_store_partitions<E: Into<anyhow::Error>>(
    logical_sector_size: u32,
    disk_size_bytes: u64,
    mut read_exact_at: impl FnMut(u64, &mut [u8]) -> Result<(), E>,
) -> anyhow::Result<Vec<GptCbtStorePartition>> {
    ensure!(valid_logical_sector_size(logical_sector_size), "invalid logical sector size {logical_sector_size}");
    let sector = u64::from(logical_sector_size);
    let sector_u = logical_sector_size as usize;
    ensure!(
        disk_size_bytes > 0 && disk_size_bytes.is_multiple_of(sector),
        "disk_size {disk_size_bytes} not aligned to {sector}"
    );
    let total_sectors = disk_size_bytes / sector;
    if total_sectors < 6 {
        return Ok(Vec::new());
    }

    let mut head = vec![0u8; 2 * sector_u];
    read_exact_at(0, &mut head).map_err(Into::into).context("reading LBA 0..2 for GPT CBT store scan")?;

    // Active non-GPT MBR disks (0x55AA without a 0xEE protective/hybrid entry) must not match
    // stale leftover GPT headers from an earlier format.
    let has_mbr_sig = head.len() >= 512 && head[510] == 0x55 && head[511] == 0xaa;
    let has_protective = has_mbr_sig && (0..4).any(|s| head[446 + s * 16 + 4] == 0xee);
    if has_mbr_sig && !has_protective {
        return Ok(Vec::new());
    }

    let pri_err = match try_scan_gpt_cbt_stores_for_header(
        &head[sector_u..2 * sector_u],
        "primary GPT",
        1,
        logical_sector_size,
        disk_size_bytes,
        &mut read_exact_at,
    )? {
        Ok(parts) => return Ok(parts),
        Err(e) => e,
    };

    let bkp_lba = total_sectors - 1;
    let mut bkp_hdr = vec![0u8; sector_u];
    read_exact_at(bkp_lba * sector, &mut bkp_hdr)
        .map_err(Into::into)
        .context("reading backup GPT header for CBT store scan")?;
    match try_scan_gpt_cbt_stores_for_header(
        &bkp_hdr,
        "backup GPT",
        bkp_lba,
        logical_sector_size,
        disk_size_bytes,
        &mut read_exact_at,
    )? {
        Ok(parts) => Ok(parts),
        Err(bkp_err) if has_protective => {
            bail!("invalid GPT on disk (primary: {pri_err:#}; backup: {bkp_err:#})")
        }
        Err(_) => Ok(Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::{GPT_TYPE_BASIC_DATA, GPT_TYPE_ESP, GPT_TYPE_MSR, ONE_MIB, PartitionRole};

    fn sample_gpt_layout(sector_size: u32, disk_size: u64) -> DiskLayout {
        DiskLayout {
            version: DISK_LAYOUT_VERSION,
            style: PartitionStyle::Gpt,
            disk_size_bytes: disk_size,
            logical_sector_size: sector_size,
            physical_sector_size: sector_size.max(4096),
            disk_guid: Some(new_guid_v4().unwrap()),
            mbr_signature: None,
            mbr_boot_code_hex: None,
            was_dynamic_system_disk: false,
            partitions: vec![
                PartitionRecord {
                    part_name: "p1_esp".into(),
                    partition_number: 1,
                    role: PartitionRole::Esp,
                    start_offset: ONE_MIB,
                    length_bytes: 2 * ONE_MIB,
                    filesystem: Some("FAT32".into()),
                    gpt_type_guid: Some(GPT_TYPE_ESP),
                    gpt_part_guid: Some(new_guid_v4().unwrap()),
                    gpt_attributes: 0,
                    gpt_name: "EFI system partition".into(),
                    mbr_type: None,
                    mbr_bootable: false,
                    backup_volume_guid: None,
                },
                PartitionRecord {
                    part_name: "p2_msr".into(),
                    partition_number: 2,
                    role: PartitionRole::Msr,
                    start_offset: 3 * ONE_MIB,
                    length_bytes: ONE_MIB,
                    filesystem: None,
                    gpt_type_guid: Some(GPT_TYPE_MSR),
                    gpt_part_guid: Some(new_guid_v4().unwrap()),
                    gpt_attributes: 0x8000_0000_0000_0000,
                    gpt_name: "Microsoft reserved partition".into(),
                    mbr_type: None,
                    mbr_bootable: false,
                    backup_volume_guid: None,
                },
                PartitionRecord {
                    part_name: "p3_data".into(),
                    partition_number: 3,
                    role: PartitionRole::Data,
                    start_offset: 4 * ONE_MIB,
                    length_bytes: 8 * ONE_MIB,
                    filesystem: Some("NTFS".into()),
                    gpt_type_guid: Some(GPT_TYPE_BASIC_DATA),
                    gpt_part_guid: Some(new_guid_v4().unwrap()),
                    gpt_attributes: 0,
                    gpt_name: "Basic data partition".into(),
                    mbr_type: None,
                    mbr_bootable: false,
                    backup_volume_guid: None,
                },
            ],
        }
    }

    #[test]
    fn crc32_ieee_matches_standard_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32_ieee(b""), 0);
    }

    #[test]
    fn gpt_roundtrip_512e_and_4kn_and_larger_target() {
        for sector_size in [512u32, 4096u32] {
            let src_size = 16 * ONE_MIB;
            let dst_size = 32 * ONE_MIB;
            let layout = sample_gpt_layout(sector_size, src_size);
            let tables = build_gpt_tables(&layout, dst_size).unwrap();

            let sector = u64::from(sector_size);
            let dst_sectors = dst_size / sector;
            let entry_sectors = gpt_entry_sectors(sector_size);
            assert_eq!(tables.backup_header_offset, (dst_sectors - 1) * sector);
            assert_eq!(tables.backup_entries_offset, (dst_sectors - 1 - entry_sectors) * sector);
            assert_eq!(read_u64_le(&tables.primary_header, 32), dst_sectors - 1);
            assert_eq!(read_u64_le(&tables.primary_header, 48), dst_sectors - 2 - entry_sectors);

            let parsed =
                parse_gpt_from_sectors(sector_size, dst_size, &tables.primary_region(), &tables.backup_region())
                    .unwrap();
            assert_eq!(parsed.disk_guid, layout.disk_guid);
            assert_eq!(parsed.partitions.len(), layout.partitions.len());
            for (got, want) in parsed.partitions.iter().zip(&layout.partitions) {
                assert_eq!(got.partition_number, want.partition_number);
                assert_eq!(got.start_offset, want.start_offset);
                assert_eq!(got.length_bytes, want.length_bytes);
                assert_eq!(got.gpt_type_guid, want.gpt_type_guid);
                assert_eq!(got.gpt_part_guid, want.gpt_part_guid);
                assert_eq!(got.gpt_attributes, want.gpt_attributes);
                assert_eq!(got.gpt_name, want.gpt_name);
            }
        }
    }

    #[test]
    fn fresh_guids_and_mbr_roundtrip() {
        let orig = sample_gpt_layout(512, 16 * ONE_MIB);
        let fresh = orig.with_fresh_guids().unwrap();
        assert_ne!(fresh.disk_guid, orig.disk_guid);
        for (a, b) in orig.partitions.iter().zip(&fresh.partitions) {
            assert_ne!(a.gpt_part_guid, b.gpt_part_guid);
        }
        let tables = build_gpt_tables(&fresh, 16 * ONE_MIB).unwrap();
        let parsed =
            parse_gpt_from_sectors(512, 16 * ONE_MIB, &tables.primary_region(), &tables.backup_region()).unwrap();
        assert_eq!(parsed.disk_guid, fresh.disk_guid);

        let mbr = DiskLayout {
            version: DISK_LAYOUT_VERSION,
            style: PartitionStyle::Mbr,
            disk_size_bytes: 16 * ONE_MIB,
            logical_sector_size: 512,
            physical_sector_size: 512,
            disk_guid: None,
            mbr_signature: Some(0x1234_5678),
            mbr_boot_code_hex: None,
            was_dynamic_system_disk: false,
            partitions: vec![
                PartitionRecord {
                    part_name: "p1_data".into(),
                    partition_number: 1,
                    role: PartitionRole::Data,
                    start_offset: ONE_MIB,
                    length_bytes: 4 * ONE_MIB,
                    filesystem: Some("NTFS".into()),
                    gpt_type_guid: None,
                    gpt_part_guid: None,
                    gpt_attributes: 0,
                    gpt_name: String::new(),
                    mbr_type: Some(0x07),
                    mbr_bootable: true,
                    backup_volume_guid: None,
                },
                PartitionRecord {
                    part_name: "p3_winre".into(),
                    partition_number: 3,
                    role: PartitionRole::WinRe,
                    start_offset: 6 * ONE_MIB,
                    length_bytes: 2 * ONE_MIB,
                    filesystem: Some("NTFS".into()),
                    gpt_type_guid: None,
                    gpt_part_guid: None,
                    gpt_attributes: 0,
                    gpt_name: String::new(),
                    mbr_type: Some(0x27),
                    mbr_bootable: false,
                    backup_volume_guid: None,
                },
            ],
        };
        let mbr_fresh = mbr.with_fresh_guids().unwrap();
        assert_ne!(mbr_fresh.mbr_signature, mbr.mbr_signature);
        assert_ne!(mbr_fresh.mbr_signature, Some(0));

        let lba0 = build_mbr_sector(&mbr_fresh).unwrap();
        let parsed_mbr = parse_mbr_sector(512, 16 * ONE_MIB, &lba0).unwrap();
        assert_eq!(parsed_mbr.mbr_signature, mbr_fresh.mbr_signature);
        assert_eq!(parsed_mbr.mbr_boot_code_hex, None);
        assert_eq!(parsed_mbr.partitions.len(), 2);
        assert_eq!(parsed_mbr.partitions[0].partition_number, 1);
        assert!(parsed_mbr.partitions[0].mbr_bootable);
        assert_eq!(parsed_mbr.partitions[1].partition_number, 3);
        assert_eq!(parsed_mbr.partitions[1].role, PartitionRole::WinRe);
    }

    #[test]
    fn mbr_boot_code_roundtrips_json_and_sector_and_rejects_extended_types() {
        let mut boot_code = [0u8; MBR_BOOT_CODE_LEN];
        for (i, b) in boot_code.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(37)) ^ 0x5a) as u8;
        }
        let boot_hex = encode_mbr_boot_code(&boot_code);
        let mbr = DiskLayout {
            version: DISK_LAYOUT_VERSION,
            style: PartitionStyle::Mbr,
            disk_size_bytes: 16 * ONE_MIB,
            logical_sector_size: 512,
            physical_sector_size: 512,
            disk_guid: None,
            mbr_signature: Some(0xdead_beef),
            mbr_boot_code_hex: Some(boot_hex.clone()),
            was_dynamic_system_disk: false,
            partitions: vec![PartitionRecord {
                part_name: "p1_data".into(),
                partition_number: 1,
                role: PartitionRole::Data,
                start_offset: ONE_MIB,
                length_bytes: 4 * ONE_MIB,
                filesystem: Some("NTFS".into()),
                gpt_type_guid: None,
                gpt_part_guid: None,
                gpt_attributes: 0,
                gpt_name: String::new(),
                mbr_type: Some(0x07),
                mbr_bootable: true,
                backup_volume_guid: None,
            }],
        };

        let json = mbr.to_json_bytes().unwrap();
        let decoded = DiskLayout::from_json_bytes(&json).unwrap();
        assert_eq!(decoded.mbr_boot_code_hex.as_deref(), Some(boot_hex.as_str()));

        let fresh = decoded.with_fresh_guids().unwrap();
        assert_eq!(fresh.mbr_boot_code_hex.as_deref(), Some(boot_hex.as_str()));

        let lba0 = build_mbr_sector(&fresh).unwrap();
        assert_eq!(&lba0[..MBR_BOOT_CODE_LEN], &boot_code);

        let parsed = parse_mbr_sector(512, 16 * ONE_MIB, &lba0).unwrap();
        assert_eq!(parsed.mbr_boot_code_hex.as_deref(), Some(boot_hex.as_str()));
        assert_eq!(parsed.mbr_signature, fresh.mbr_signature);

        for ext_ty in [0x05u8, 0x0f, 0x85] {
            let mut bad_lba0 = lba0.clone();
            bad_lba0[446 + 4] = ext_ty;
            assert!(
                parse_mbr_sector(512, 16 * ONE_MIB, &bad_lba0).is_err(),
                "extended MBR type 0x{ext_ty:02x} must be rejected"
            );
        }
    }

    #[test]
    fn rejects_corrupt_crc_overlapping_sector_mismatch_and_undersized_disk() {
        let layout = sample_gpt_layout(512, 16 * ONE_MIB);
        assert!(layout.check_target_compatibility(16 * ONE_MIB, 4096).is_err());
        assert!(layout.check_target_compatibility(10 * ONE_MIB, 512).is_err());

        let tables = build_gpt_tables(&layout, 16 * ONE_MIB).unwrap();
        let mut bad_primary = tables.primary_region();
        bad_primary[512 + 24] ^= 0x01;
        assert!(parse_gpt_from_sectors(512, 16 * ONE_MIB, &bad_primary, &tables.backup_region()).is_err());

        let mut bad_backup = tables.backup_region();
        let last = bad_backup.len() - 1;
        bad_backup[last - 500] ^= 0xff;
        assert!(parse_gpt_from_sectors(512, 16 * ONE_MIB, &tables.primary_region(), &bad_backup).is_err());

        let mut overlap = layout.clone();
        overlap.partitions[1].start_offset = overlap.partitions[0].start_offset + ONE_MIB;
        assert!(overlap.validate().is_err());
    }

    #[test]
    fn read_partition_layout_supports_over_128_gpt_entries() {
        let sector_size = 512u32;
        let sector = u64::from(sector_size);
        let disk_size = 4 * ONE_MIB;
        let total_sectors = disk_size / sector;
        let num_entries = 256u32;
        let entry_size = GPT_ENTRY_SIZE;
        let entry_bytes = (num_entries * entry_size) as usize;
        let entry_sectors = (entry_bytes as u64).div_ceil(sector);
        let first_usable = 2 + entry_sectors;
        let alternate_lba = total_sectors - 1;
        let backup_entries_lba = alternate_lba - entry_sectors;
        let last_usable = backup_entries_lba - 1;

        let disk_guid = new_guid_v4().unwrap();
        let part_guid = new_guid_v4().unwrap();
        let start_lba = ONE_MIB / sector;
        let end_lba = (2 * ONE_MIB) / sector - 1;

        let mut entries = vec![0u8; entry_bytes];
        entries[0..16].copy_from_slice(&GPT_TYPE_BASIC_DATA);
        entries[16..32].copy_from_slice(&part_guid);
        entries[32..40].copy_from_slice(&start_lba.to_le_bytes());
        entries[40..48].copy_from_slice(&end_lba.to_le_bytes());
        let entries_crc = crc32_ieee(&entries);

        let make_hdr = |my_lba: u64, alt_lba: u64, entry_lba: u64| {
            let mut hdr = vec![0u8; sector_size as usize];
            hdr[0..8].copy_from_slice(GPT_SIGNATURE);
            hdr[8..12].copy_from_slice(&GPT_REVISION_1_0.to_le_bytes());
            hdr[12..16].copy_from_slice(&GPT_HEADER_SIZE.to_le_bytes());
            hdr[24..32].copy_from_slice(&my_lba.to_le_bytes());
            hdr[32..40].copy_from_slice(&alt_lba.to_le_bytes());
            hdr[40..48].copy_from_slice(&first_usable.to_le_bytes());
            hdr[48..56].copy_from_slice(&last_usable.to_le_bytes());
            hdr[56..72].copy_from_slice(&disk_guid);
            hdr[72..80].copy_from_slice(&entry_lba.to_le_bytes());
            hdr[80..84].copy_from_slice(&num_entries.to_le_bytes());
            hdr[84..88].copy_from_slice(&entry_size.to_le_bytes());
            hdr[88..92].copy_from_slice(&entries_crc.to_le_bytes());
            let crc = crc32_ieee(&hdr[..GPT_HEADER_SIZE as usize]);
            hdr[16..20].copy_from_slice(&crc.to_le_bytes());
            hdr
        };

        let mut disk = vec![0u8; disk_size as usize];
        let pmbr = build_protective_mbr(sector_size, total_sectors);
        disk[0..sector_size as usize].copy_from_slice(&pmbr);
        disk[sector_size as usize..2 * sector_size as usize].copy_from_slice(&make_hdr(1, alternate_lba, 2));
        disk[2 * sector_size as usize..2 * sector_size as usize + entry_bytes].copy_from_slice(&entries);
        let bkp_entries_off = (backup_entries_lba * sector) as usize;
        disk[bkp_entries_off..bkp_entries_off + entry_bytes].copy_from_slice(&entries);
        let bkp_hdr_off = (alternate_lba * sector) as usize;
        disk[bkp_hdr_off..bkp_hdr_off + sector_size as usize].copy_from_slice(&make_hdr(
            alternate_lba,
            1,
            backup_entries_lba,
        ));

        let parsed = read_partition_layout(sector_size, disk_size, |off, buf| -> std::io::Result<()> {
            let start = off as usize;
            buf.copy_from_slice(&disk[start..start + buf.len()]);
            Ok(())
        })
        .unwrap();
        assert_eq!(parsed.disk_guid, Some(disk_guid));
        assert_eq!(parsed.partitions.len(), 1);
        assert_eq!(parsed.partitions[0].gpt_part_guid, Some(part_guid));
        assert_eq!(parsed.partitions[0].start_offset, ONE_MIB);
        assert_eq!(parsed.partitions[0].length_bytes, ONE_MIB);
    }

    #[test]
    fn scan_gpt_cbt_store_partitions_tolerates_grown_disk_and_single_copy_corruption() {
        let sector_size = 512u32;
        let orig_size = 16 * ONE_MIB;
        let store_guid = new_guid_v4().unwrap();
        let layout = DiskLayout {
            version: DISK_LAYOUT_VERSION,
            style: PartitionStyle::Gpt,
            disk_size_bytes: orig_size,
            logical_sector_size: sector_size,
            physical_sector_size: 4096,
            disk_guid: Some(new_guid_v4().unwrap()),
            mbr_signature: None,
            mbr_boot_code_hex: None,
            was_dynamic_system_disk: false,
            partitions: vec![
                PartitionRecord {
                    part_name: "p1_data".into(),
                    partition_number: 1,
                    role: PartitionRole::Data,
                    start_offset: ONE_MIB,
                    length_bytes: 4 * ONE_MIB,
                    filesystem: Some("NTFS".into()),
                    gpt_type_guid: Some(GPT_TYPE_BASIC_DATA),
                    gpt_part_guid: Some(new_guid_v4().unwrap()),
                    gpt_attributes: 0,
                    gpt_name: "Data".into(),
                    mbr_type: None,
                    mbr_bootable: false,
                    backup_volume_guid: None,
                },
                PartitionRecord {
                    part_name: "p2_cbtstore".into(),
                    partition_number: 2,
                    role: PartitionRole::StrataCbtStore,
                    start_offset: 5 * ONE_MIB,
                    length_bytes: 4 * ONE_MIB,
                    filesystem: None,
                    gpt_type_guid: Some(STRATA_CBT_STORE_TYPE_GUID),
                    gpt_part_guid: Some(store_guid),
                    gpt_attributes: 0,
                    gpt_name: "StrataCbtStore".into(),
                    mbr_type: None,
                    mbr_bootable: false,
                    backup_volume_guid: None,
                },
            ],
        };
        let tables = build_gpt_tables(&layout, orig_size).unwrap();
        let mut base_disk = vec![0u8; orig_size as usize];
        let pri_region = tables.primary_region();
        base_disk[..pri_region.len()].copy_from_slice(&pri_region);
        let bkp_region = tables.backup_region();
        let bkp_off = tables.backup_entries_offset as usize;
        base_disk[bkp_off..bkp_off + bkp_region.len()].copy_from_slice(&bkp_region);

        let expected = vec![GptCbtStorePartition {
            partition_number: 2,
            start_offset: 5 * ONE_MIB,
            length_bytes: 4 * ONE_MIB,
            partition_guid: store_guid,
        }];
        fn read_mem(img: &[u8]) -> impl FnMut(u64, &mut [u8]) -> std::io::Result<()> + '_ {
            move |off: u64, buf: &mut [u8]| {
                let s = off as usize;
                buf.copy_from_slice(&img[s..s + buf.len()]);
                Ok(())
            }
        }

        // 1. Grown GPT disk (`alternate_lba != total_sectors - 1`, new tail empty):
        // strict parser rejects, UEFI-tolerant scanner still finds the store via primary GPT.
        let mut grown = base_disk.clone();
        grown.resize((32 * ONE_MIB) as usize, 0);
        assert!(read_partition_layout(sector_size, grown.len() as u64, read_mem(&grown)).is_err());
        assert_eq!(scan_gpt_cbt_store_partitions(sector_size, grown.len() as u64, read_mem(&grown)).unwrap(), expected);

        // 2. Corrupt backup GPT with valid primary GPT.
        let mut bad_backup = base_disk.clone();
        let last_off = tables.backup_header_offset as usize;
        bad_backup[last_off..last_off + 16].fill(0);
        assert!(read_partition_layout(sector_size, orig_size, read_mem(&bad_backup)).is_err());
        assert_eq!(scan_gpt_cbt_store_partitions(sector_size, orig_size, read_mem(&bad_backup)).unwrap(), expected);

        // 3. Corrupt primary GPT header (and separately corrupt primary entry array CRC) falls back
        // per UEFI §5.3.2 to backup GPT at `total_sectors - 1`.
        let mut bad_pri_hdr = base_disk.clone();
        bad_pri_hdr[sector_size as usize..2 * sector_size as usize].fill(0);
        assert_eq!(scan_gpt_cbt_store_partitions(sector_size, orig_size, read_mem(&bad_pri_hdr)).unwrap(), expected);

        let mut bad_pri_entries = base_disk.clone();
        bad_pri_entries[2 * sector_size as usize] ^= 0xff;
        assert_eq!(
            scan_gpt_cbt_store_partitions(sector_size, orig_size, read_mem(&bad_pri_entries)).unwrap(),
            expected
        );

        // 4. Plain non-0xEE MBR overwrites LBA 0 -> stale GPT headers are ignored.
        let mut reformatted_mbr = base_disk;
        reformatted_mbr[446..510].fill(0);
        reformatted_mbr[446 + 4] = 0x07;
        assert!(scan_gpt_cbt_store_partitions(sector_size, orig_size, read_mem(&reformatted_mbr)).unwrap().is_empty());
    }
}
