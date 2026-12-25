// SPDX-License-Identifier: CC0-1.0

//! Pure-Rust MS-VHDX v1.0 dynamic virtual disk container, Castagnoli CRC-32C,
//! single-volume synthetic-GPT restore target (`VolumeVhdxTarget`), and whole-disk
//! `RawDiskBackend` (`DiskVhdxBackend`) for read-only snapshot browsing.
//!
//! On-disk layout created by `VhdxFile::create`:
//! - `0x00000..0x10000` (64 KiB): File Type Identifier (`"vhdxfile"`, UTF-16LE `"MesaStrata"`)
//! - `0x10000..0x11000` / `0x20000..0x21000` (4 KiB each): Header 1 (`seq=1`) & Header 2 (`seq=2`)
//! - `0x30000..0x40000` / `0x40000..0x50000` (64 KiB each): Region Table 1 & Region Table 2
//! - `1 MiB..2 MiB`: zeroed 1 MiB Log Region (`LogGuid = 0`)
//! - `2 MiB..3 MiB`: Metadata Region (5 required items; payloads at region offset `0x10000`)
//! - `3 MiB..3 MiB + bat_len`: BAT with interleaved empty sector-bitmap slots
//! - `3 MiB + bat_len..`: 1 MiB-aligned 2 MiB dynamic payload blocks (unwritten/zero blocks stay
//!   `PAYLOAD_BLOCK_NOT_PRESENT`, achieving container-level sparseness on any host filesystem).

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, bail, ensure};
use strata_blockio::hash::is_all_zero;
use strata_blockio::restore::RestoreTarget;

use crate::gpt::{build_gpt_tables, build_mbr_sector, read_partition_layout};
use crate::layout::{
    DISK_LAYOUT_VERSION, DiskLayout, GPT_TYPE_BASIC_DATA, ONE_MIB, PartitionRecord, PartitionRole, PartitionStyle,
    gpt_backup_reserved_sectors, gpt_first_usable_lba, guid_from_fields, new_guid_v4,
};
use crate::plan::RawDiskBackend;

pub const VHDX_DEFAULT_BLOCK_SIZE: u32 = 2 * 1024 * 1024;
pub const VHDX_MIN_BLOCK_SIZE: u32 = 1024 * 1024;
pub const VHDX_MAX_BLOCK_SIZE: u32 = 256 * 1024 * 1024;
pub const VHDX_MAX_VIRTUAL_DISK_SIZE: u64 = 64 * 1024 * 1024 * 1024 * 1024;
pub const VHDX_PHYSICAL_SECTOR_SIZE: u32 = 4096;

const FILE_ID_SIGNATURE: &[u8; 8] = b"vhdxfile";
const HEADER_SIGNATURE: &[u8; 4] = b"head";
const REGION_SIGNATURE: &[u8; 4] = b"regi";
const METADATA_SIGNATURE: &[u8; 8] = b"metadata";

const HEADER1_OFFSET: u64 = 0x10000;
const HEADER2_OFFSET: u64 = 0x20000;
const HEADER_LEN: usize = 4096;
const REGION1_OFFSET: u64 = 0x30000;
const REGION2_OFFSET: u64 = 0x40000;
const REGION_TABLE_LEN: usize = 65_536;
const LOG_OFFSET: u64 = ONE_MIB;
const LOG_LENGTH: u32 = ONE_MIB as u32;
const METADATA_OFFSET: u64 = 2 * ONE_MIB;
const METADATA_LENGTH: u32 = ONE_MIB as u32;
const METADATA_PAYLOAD_START: u32 = 0x10000;
const BAT_OFFSET: u64 = 3 * ONE_MIB;
const MAX_TABLE_ENTRIES: u32 = 2047;

const PAYLOAD_BLOCK_NOT_PRESENT: u64 = 0;
const PAYLOAD_BLOCK_UNDEFINED: u64 = 1;
const PAYLOAD_BLOCK_ZERO: u64 = 2;
const PAYLOAD_BLOCK_UNMAPPED: u64 = 3;
const PAYLOAD_BLOCK_FULLY_PRESENT: u64 = 6;

const BAT_STATE_MASK: u64 = 0x7;
const BAT_RESERVED_MASK: u64 = 0x000F_FFF8;
const BAT_OFFSET_MASK: u64 = !0x000F_FFFF;

const META_FLAG_IS_VIRTUAL_DISK: u32 = 0x2;
const META_FLAG_IS_REQUIRED: u32 = 0x4;

// MS-VHDX v1.0 well-known Region and Metadata item GUIDs (mixed-endian on-disk layout).
const REGION_METADATA_GUID: [u8; 16] =
    guid_from_fields(0x8B7C_A206, 0x4790, 0x4B9A, [0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E]);
const REGION_BAT_GUID: [u8; 16] =
    guid_from_fields(0x2DC2_7766, 0xF623, 0x4200, [0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08]);

const META_FILE_PARAMETERS_GUID: [u8; 16] =
    guid_from_fields(0xCAA1_6737, 0xFA36, 0x4D43, [0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B]);
const META_VIRTUAL_DISK_SIZE_GUID: [u8; 16] =
    guid_from_fields(0x2FA5_4224, 0xCD1B, 0x4876, [0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8]);
const META_PAGE83_DATA_GUID: [u8; 16] =
    guid_from_fields(0xBECA_12AB, 0xB2E6, 0x4523, [0x93, 0xEF, 0xC3, 0x09, 0xE0, 0x00, 0xC7, 0x46]);
const META_LOGICAL_SECTOR_SIZE_GUID: [u8; 16] =
    guid_from_fields(0x8141_BF1D, 0xA96F, 0x4709, [0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F]);
const META_PHYSICAL_SECTOR_SIZE_GUID: [u8; 16] =
    guid_from_fields(0xCDA3_48C7, 0x445D, 0x4471, [0x9C, 0xC9, 0xE9, 0x88, 0x52, 0x51, 0xC5, 0x56]);

static ZERO_CHUNK: [u8; 65_536] = [0u8; 65_536];

// Castagnoli reflected polynomial 0x82F63B78 (reverse of 0x1EDC6F41, RFC 3720 / MS-VHDX).
const fn make_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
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

const CRC32C_TABLE: [u32; 256] = make_crc32c_table();

pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = (crc >> 8) ^ CRC32C_TABLE[((crc ^ u32::from(b)) & 0xFF) as usize];
    }
    !crc
}

pub fn align_up(value: u64, align: u64) -> anyhow::Result<u64> {
    ensure!(align > 0 && align.is_power_of_two(), "alignment {align} must be a power of two");
    let rem = value & (align - 1);
    if rem == 0 {
        Ok(value)
    } else {
        value.checked_add(align - rem).ok_or_else(|| anyhow::anyhow!("align_up overflow for {value} to {align}"))
    }
}

pub fn vhdx_chunk_ratio(logical_sector_size: u32, block_size: u32) -> anyhow::Result<u64> {
    ensure!(
        logical_sector_size == 512 || logical_sector_size == 4096,
        "VHDX logical sector size must be 512 or 4096 (got {logical_sector_size})"
    );
    ensure!(
        (VHDX_MIN_BLOCK_SIZE..=VHDX_MAX_BLOCK_SIZE).contains(&block_size) && block_size.is_power_of_two(),
        "VHDX block size must be a power of two in 1 MiB..=256 MiB (got {block_size})"
    );
    // MS-VHDX §2.5.1: ChunkRatio = (2^23 * LogicalSectorSize) / BlockSize.
    let num = (1u64 << 23) * u64::from(logical_sector_size);
    let bs = u64::from(block_size);
    ensure!(
        num.is_multiple_of(bs) && num >= bs,
        "invalid VHDX chunk ratio for sector={logical_sector_size} block={bs}"
    );
    Ok(num / bs)
}

pub fn vhdx_bat_index(payload_block_index: u64, chunk_ratio: u64) -> u64 {
    payload_block_index + payload_block_index / chunk_ratio
}

pub fn vhdx_total_bat_entries(
    virtual_disk_size: u64,
    logical_sector_size: u32,
    block_size: u32,
) -> anyhow::Result<(u64, u64, u64)> {
    let chunk_ratio = vhdx_chunk_ratio(logical_sector_size, block_size)?;
    let data_blocks = virtual_disk_size.div_ceil(u64::from(block_size));
    let total_entries = data_blocks
        .checked_add(data_blocks.saturating_sub(1) / chunk_ratio)
        .ok_or_else(|| anyhow::anyhow!("VHDX BAT entry count overflow"))?;
    Ok((chunk_ratio, data_blocks, total_entries))
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VhdxHeader {
    sequence_number: u64,
    file_write_guid: [u8; 16],
    data_write_guid: [u8; 16],
    log_guid: [u8; 16],
    log_version: u16,
    version: u16,
    log_length: u32,
    log_offset: u64,
}

impl VhdxHeader {
    fn encode(&self) -> [u8; HEADER_LEN] {
        let mut buf = [0u8; HEADER_LEN];
        buf[0..4].copy_from_slice(HEADER_SIGNATURE);
        buf[8..16].copy_from_slice(&self.sequence_number.to_le_bytes());
        buf[16..32].copy_from_slice(&self.file_write_guid);
        buf[32..48].copy_from_slice(&self.data_write_guid);
        buf[48..64].copy_from_slice(&self.log_guid);
        buf[64..66].copy_from_slice(&self.log_version.to_le_bytes());
        buf[66..68].copy_from_slice(&self.version.to_le_bytes());
        buf[68..72].copy_from_slice(&self.log_length.to_le_bytes());
        buf[72..80].copy_from_slice(&self.log_offset.to_le_bytes());
        let sum = crc32c(&buf);
        buf[4..8].copy_from_slice(&sum.to_le_bytes());
        buf
    }

    fn parse_crc(raw: &[u8; HEADER_LEN]) -> anyhow::Result<Self> {
        ensure!(&raw[0..4] == HEADER_SIGNATURE, "missing VHDX header signature");
        let stored_crc = read_u32_le(raw, 4);
        let mut tmp = *raw;
        tmp[4..8].fill(0);
        let calc_crc = crc32c(&tmp);
        ensure!(
            calc_crc == stored_crc,
            "VHDX header CRC-32C mismatch (stored 0x{stored_crc:08x}, calc 0x{calc_crc:08x})"
        );

        let mut file_write_guid = [0u8; 16];
        file_write_guid.copy_from_slice(&raw[16..32]);
        let mut data_write_guid = [0u8; 16];
        data_write_guid.copy_from_slice(&raw[32..48]);
        let mut log_guid = [0u8; 16];
        log_guid.copy_from_slice(&raw[48..64]);

        Ok(Self {
            sequence_number: read_u64_le(raw, 8),
            file_write_guid,
            data_write_guid,
            log_guid,
            log_version: read_u16_le(raw, 64),
            version: read_u16_le(raw, 66),
            log_length: read_u32_le(raw, 68),
            log_offset: read_u64_le(raw, 72),
        })
    }

    fn validate(&self, file_len: u64) -> anyhow::Result<()> {
        ensure!(self.version == 1, "unsupported VHDX version {} (expected 1)", self.version);
        ensure!(self.log_guid == [0u8; 16], "VHDX contains an active un-replayed log (non-zero LogGuid)");
        ensure!(self.log_version == 0, "unsupported VHDX log version {}", self.log_version);
        ensure!(
            u64::from(self.log_length).is_multiple_of(ONE_MIB) && self.log_offset.is_multiple_of(ONE_MIB),
            "VHDX log region (offset={}, len={}) is not 1 MiB-aligned",
            self.log_offset,
            self.log_length
        );
        if self.log_length > 0 {
            ensure!(self.log_offset >= ONE_MIB, "VHDX log offset {} overlaps header section", self.log_offset);
            let log_end = self
                .log_offset
                .checked_add(u64::from(self.log_length))
                .ok_or_else(|| anyhow::anyhow!("VHDX log end overflow"))?;
            ensure!(
                log_end <= file_len,
                "VHDX log region ({}..{log_end}) exceeds file length {file_len}",
                self.log_offset
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RegionEntry {
    guid: [u8; 16],
    file_offset: u64,
    length: u32,
    required: u32,
}

fn encode_region_table(entries: &[RegionEntry]) -> Vec<u8> {
    let mut buf = vec![0u8; REGION_TABLE_LEN];
    buf[0..4].copy_from_slice(REGION_SIGNATURE);
    buf[8..12].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    for (i, e) in entries.iter().enumerate() {
        let off = 16 + i * 32;
        buf[off..off + 16].copy_from_slice(&e.guid);
        buf[off + 16..off + 24].copy_from_slice(&e.file_offset.to_le_bytes());
        buf[off + 24..off + 28].copy_from_slice(&e.length.to_le_bytes());
        buf[off + 28..off + 32].copy_from_slice(&e.required.to_le_bytes());
    }
    let sum = crc32c(&buf);
    buf[4..8].copy_from_slice(&sum.to_le_bytes());
    buf
}

fn parse_region_table_raw(raw: &[u8]) -> anyhow::Result<&[u8]> {
    ensure!(raw.len() == REGION_TABLE_LEN, "region table must be {REGION_TABLE_LEN} bytes");
    ensure!(&raw[0..4] == REGION_SIGNATURE, "missing VHDX region table signature");
    let stored_crc = read_u32_le(raw, 4);
    let mut tmp = raw.to_vec();
    tmp[4..8].fill(0);
    let calc_crc = crc32c(&tmp);
    ensure!(
        calc_crc == stored_crc,
        "VHDX region table CRC-32C mismatch (stored 0x{stored_crc:08x}, calc 0x{calc_crc:08x})"
    );
    Ok(raw)
}

fn validate_region_table(
    raw: &[u8],
    file_len: u64,
    log_offset: u64,
    log_length: u32,
) -> anyhow::Result<Vec<RegionEntry>> {
    ensure!(raw.len() == REGION_TABLE_LEN, "region table must be {REGION_TABLE_LEN} bytes");
    let count = read_u32_le(raw, 8);
    let reserved = read_u32_le(raw, 12);
    ensure!(reserved == 0, "non-zero VHDX region table reserved field 0x{reserved:08x}");
    ensure!(count <= MAX_TABLE_ENTRIES, "VHDX region table entry count {count} exceeds {MAX_TABLE_ENTRIES}");

    let mut entries = Vec::with_capacity(count as usize);
    let mut seen_guids = BTreeSet::new();
    let mut ranges: Vec<(u64, u64)> = Vec::with_capacity(count as usize + 1);
    if log_length > 0 {
        ranges.push((log_offset, log_offset + u64::from(log_length)));
    }

    for i in 0..(count as usize) {
        let off = 16 + i * 32;
        let mut guid = [0u8; 16];
        guid.copy_from_slice(&raw[off..off + 16]);
        let file_offset = read_u64_le(raw, off + 16);
        let length = read_u32_le(raw, off + 24);
        let required = read_u32_le(raw, off + 28);

        ensure!(seen_guids.insert(guid), "duplicate VHDX region table GUID");
        ensure!(
            file_offset >= ONE_MIB && file_offset.is_multiple_of(ONE_MIB),
            "VHDX region offset {file_offset} must be >= 1 MiB and 1 MiB-aligned"
        );
        ensure!(
            length > 0 && u64::from(length).is_multiple_of(ONE_MIB),
            "VHDX region length {length} must be > 0 and 1 MiB-aligned"
        );
        let end = file_offset
            .checked_add(u64::from(length))
            .ok_or_else(|| anyhow::anyhow!("VHDX region end offset overflow"))?;
        ensure!(end <= file_len, "VHDX region ({file_offset}..{end}) exceeds file length {file_len}");

        let known = guid == REGION_METADATA_GUID || guid == REGION_BAT_GUID;
        if !known && (required & 1) != 0 {
            bail!("VHDX contains unsupported required region {}", crate::layout::format_guid(&guid));
        }

        ranges.push((file_offset, end));
        entries.push(RegionEntry { guid, file_offset, length, required });
    }

    ranges.sort_by_key(|&(start, _)| start);
    for pair in ranges.windows(2) {
        ensure!(
            pair[0].1 <= pair[1].0,
            "VHDX regions overlap ({}..{} and {}..{})",
            pair[0].0,
            pair[0].1,
            pair[1].0,
            pair[1].1
        );
    }
    Ok(entries)
}

#[derive(Debug, Clone)]
struct ParsedMetadata {
    block_size: u32,
    virtual_disk_size: u64,
    page83_guid: [u8; 16],
    logical_sector_size: u32,
    physical_sector_size: u32,
}

fn encode_metadata_region(meta: &ParsedMetadata) -> Vec<u8> {
    let mut buf = vec![0u8; METADATA_LENGTH as usize];
    buf[0..8].copy_from_slice(METADATA_SIGNATURE);
    buf[10..12].copy_from_slice(&5u16.to_le_bytes());

    let mut file_params = [0u8; 8];
    file_params[0..4].copy_from_slice(&meta.block_size.to_le_bytes());
    let vdisk_size = meta.virtual_disk_size.to_le_bytes();
    let logical_ss = meta.logical_sector_size.to_le_bytes();
    let physical_ss = meta.physical_sector_size.to_le_bytes();

    // MS-VHDX §2.6.2: `FileParameters` has `IsVirtualDisk=0`; the four virtual-disk geometry
    // items require `IsVirtualDisk=1 | IsRequired=1`.
    let items: [([u8; 16], u32, &[u8]); 5] = [
        (META_FILE_PARAMETERS_GUID, META_FLAG_IS_REQUIRED, &file_params),
        (META_VIRTUAL_DISK_SIZE_GUID, META_FLAG_IS_VIRTUAL_DISK | META_FLAG_IS_REQUIRED, &vdisk_size),
        (META_PAGE83_DATA_GUID, META_FLAG_IS_VIRTUAL_DISK | META_FLAG_IS_REQUIRED, &meta.page83_guid),
        (META_LOGICAL_SECTOR_SIZE_GUID, META_FLAG_IS_VIRTUAL_DISK | META_FLAG_IS_REQUIRED, &logical_ss),
        (META_PHYSICAL_SECTOR_SIZE_GUID, META_FLAG_IS_VIRTUAL_DISK | META_FLAG_IS_REQUIRED, &physical_ss),
    ];

    let mut payload_off = METADATA_PAYLOAD_START;
    for (idx, &(guid, flags, data)) in items.iter().enumerate() {
        let entry_off = 32 + idx * 32;
        buf[entry_off..entry_off + 16].copy_from_slice(&guid);
        buf[entry_off + 16..entry_off + 20].copy_from_slice(&payload_off.to_le_bytes());
        buf[entry_off + 20..entry_off + 24].copy_from_slice(&(data.len() as u32).to_le_bytes());
        buf[entry_off + 24..entry_off + 28].copy_from_slice(&flags.to_le_bytes());

        let p = payload_off as usize;
        buf[p..p + data.len()].copy_from_slice(data);
        payload_off += data.len() as u32;
    }
    buf
}

fn parse_metadata_region(raw: &[u8]) -> anyhow::Result<ParsedMetadata> {
    ensure!(raw.len() >= METADATA_PAYLOAD_START as usize, "VHDX metadata region shorter than 64 KiB");
    ensure!(&raw[0..8] == METADATA_SIGNATURE, "missing VHDX metadata table signature");
    ensure!(read_u16_le(raw, 8) == 0, "non-zero VHDX metadata header reserved field");
    let count = u32::from(read_u16_le(raw, 10));
    ensure!(count <= MAX_TABLE_ENTRIES, "VHDX metadata entry count {count} exceeds {MAX_TABLE_ENTRIES}");

    let mut block_size: Option<u32> = None;
    let mut virtual_disk_size: Option<u64> = None;
    let mut page83_guid: Option<[u8; 16]> = None;
    let mut logical_sector_size: Option<u32> = None;
    let mut physical_sector_size: Option<u32> = None;
    let mut seen = BTreeSet::new();

    for i in 0..(count as usize) {
        let off = 32 + i * 32;
        let mut item_id = [0u8; 16];
        item_id.copy_from_slice(&raw[off..off + 16]);
        let item_offset = read_u32_le(raw, off + 16);
        let item_len = read_u32_le(raw, off + 20);
        let flags = read_u32_le(raw, off + 24);
        let is_user = (flags & 0x1) != 0;
        let is_required = (flags & META_FLAG_IS_REQUIRED) != 0;

        ensure!(seen.insert((item_id, is_user)), "duplicate VHDX metadata item");
        let payload = if item_len == 0 {
            &raw[0..0]
        } else {
            ensure!(item_offset >= METADATA_PAYLOAD_START, "VHDX metadata item offset {item_offset} < 64 KiB");
            let end = (item_offset as usize)
                .checked_add(item_len as usize)
                .ok_or_else(|| anyhow::anyhow!("VHDX metadata item range overflow"))?;
            ensure!(end <= raw.len(), "VHDX metadata item ({item_offset}..{end}) exceeds region length {}", raw.len());
            &raw[item_offset as usize..end]
        };

        if !is_user && item_id == META_FILE_PARAMETERS_GUID {
            ensure!(payload.len() == 8, "VHDX FileParameters length {} != 8", payload.len());
            let bs = read_u32_le(payload, 0);
            let fp_flags = read_u32_le(payload, 4);
            ensure!(
                (VHDX_MIN_BLOCK_SIZE..=VHDX_MAX_BLOCK_SIZE).contains(&bs) && bs.is_power_of_two(),
                "invalid VHDX BlockSize {bs}"
            );
            ensure!((fp_flags & 0x1) == 0, "fixed VHDX (LeaveBlocksAllocated=1) is not supported (dynamic only)");
            ensure!((fp_flags & 0x2) == 0, "differencing VHDX (HasParent=1) is not supported");
            ensure!((fp_flags & !0x3) == 0, "unsupported FileParameters reserved flags 0x{fp_flags:08x}");
            block_size = Some(bs);
        } else if !is_user && item_id == META_VIRTUAL_DISK_SIZE_GUID {
            ensure!(payload.len() == 8, "VHDX VirtualDiskSize length {} != 8", payload.len());
            virtual_disk_size = Some(read_u64_le(payload, 0));
        } else if !is_user && item_id == META_PAGE83_DATA_GUID {
            ensure!(payload.len() == 16, "VHDX Page83Data length {} != 16", payload.len());
            let mut g = [0u8; 16];
            g.copy_from_slice(payload);
            page83_guid = Some(g);
        } else if !is_user && item_id == META_LOGICAL_SECTOR_SIZE_GUID {
            ensure!(payload.len() == 4, "VHDX LogicalSectorSize length {} != 4", payload.len());
            logical_sector_size = Some(read_u32_le(payload, 0));
        } else if !is_user && item_id == META_PHYSICAL_SECTOR_SIZE_GUID {
            ensure!(payload.len() == 4, "VHDX PhysicalSectorSize length {} != 4", payload.len());
            physical_sector_size = Some(read_u32_le(payload, 0));
        } else if is_required {
            bail!("VHDX contains unsupported required metadata item {}", crate::layout::format_guid(&item_id));
        }
    }

    let block_size = block_size.ok_or_else(|| anyhow::anyhow!("VHDX metadata missing FileParameters"))?;
    let virtual_disk_size =
        virtual_disk_size.ok_or_else(|| anyhow::anyhow!("VHDX metadata missing VirtualDiskSize"))?;
    let page83_guid = page83_guid.ok_or_else(|| anyhow::anyhow!("VHDX metadata missing Page83Data"))?;
    let logical_sector_size =
        logical_sector_size.ok_or_else(|| anyhow::anyhow!("VHDX metadata missing LogicalSectorSize"))?;
    let physical_sector_size =
        physical_sector_size.ok_or_else(|| anyhow::anyhow!("VHDX metadata missing PhysicalSectorSize"))?;

    ensure!(page83_guid != [0u8; 16], "VHDX Page83Data GUID must be non-zero");
    ensure!(
        logical_sector_size == 512 || logical_sector_size == 4096,
        "unsupported VHDX LogicalSectorSize {logical_sector_size}"
    );
    ensure!(
        physical_sector_size == 512 || physical_sector_size == 4096,
        "unsupported VHDX PhysicalSectorSize {physical_sector_size}"
    );
    ensure!(
        physical_sector_size >= logical_sector_size,
        "VHDX PhysicalSectorSize {physical_sector_size} < LogicalSectorSize {logical_sector_size}"
    );
    ensure!(
        virtual_disk_size > 0
            && virtual_disk_size <= VHDX_MAX_VIRTUAL_DISK_SIZE
            && virtual_disk_size.is_multiple_of(u64::from(logical_sector_size)),
        "invalid VHDX VirtualDiskSize {virtual_disk_size} (logical_sector_size={logical_sector_size})"
    );

    Ok(ParsedMetadata { block_size, virtual_disk_size, page83_guid, logical_sector_size, physical_sector_size })
}

pub struct VhdxFile {
    file: File,
    virtual_disk_size: u64,
    logical_sector_size: u32,
    physical_sector_size: u32,
    block_size: u32,
    chunk_ratio: u64,
    bat_offset: u64,
    bat: Vec<u64>,
    header: VhdxHeader,
    active_header_slot: u8,
    next_alloc_offset: u64,
    file_write_guid_bumped: bool,
    bat_dirty: bool,
    data_dirty: bool,
}

impl VhdxFile {
    pub fn create(path: &Path, virtual_disk_size: u64, logical_sector_size: u32) -> anyhow::Result<Self> {
        ensure!(
            logical_sector_size == 512 || logical_sector_size == 4096,
            "VHDX logical sector size must be 512 or 4096 (got {logical_sector_size})"
        );
        ensure!(
            virtual_disk_size > 0
                && virtual_disk_size <= VHDX_MAX_VIRTUAL_DISK_SIZE
                && virtual_disk_size.is_multiple_of(u64::from(logical_sector_size)),
            "invalid VHDX virtual disk size {virtual_disk_size} for logical sector size {logical_sector_size}"
        );

        let block_size = VHDX_DEFAULT_BLOCK_SIZE;
        let physical_sector_size = VHDX_PHYSICAL_SECTOR_SIZE;
        let (chunk_ratio, _data_blocks, total_entries) =
            vhdx_total_bat_entries(virtual_disk_size, logical_sector_size, block_size)?;
        let bat_bytes = total_entries.checked_mul(8).ok_or_else(|| anyhow::anyhow!("VHDX BAT byte size overflow"))?;
        let bat_region_len_u64 = align_up(bat_bytes.max(1), ONE_MIB)?;
        let bat_region_len =
            u32::try_from(bat_region_len_u64).map_err(|_| anyhow::anyhow!("VHDX BAT region length overflows u32"))?;

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .with_context(|| format!("creating VHDX {}", path.display()))?;

        let file_write_guid = new_guid_v4()?;
        let data_write_guid = new_guid_v4()?;
        let page83_guid = new_guid_v4()?;

        let mut file_id = vec![0u8; 65_536];
        file_id[0..8].copy_from_slice(FILE_ID_SIGNATURE);
        for (i, unit) in "MesaStrata".encode_utf16().enumerate() {
            let off = 8 + i * 2;
            file_id[off..off + 2].copy_from_slice(&unit.to_le_bytes());
        }

        let header1 = VhdxHeader {
            sequence_number: 1,
            file_write_guid,
            data_write_guid,
            log_guid: [0u8; 16],
            log_version: 0,
            version: 1,
            log_length: LOG_LENGTH,
            log_offset: LOG_OFFSET,
        };
        let mut header2 = header1.clone();
        header2.sequence_number = 2;

        let regions = [
            RegionEntry {
                guid: REGION_METADATA_GUID,
                file_offset: METADATA_OFFSET,
                length: METADATA_LENGTH,
                required: 1,
            },
            RegionEntry { guid: REGION_BAT_GUID, file_offset: BAT_OFFSET, length: bat_region_len, required: 1 },
        ];
        let region_bytes = encode_region_table(&regions);

        let meta =
            ParsedMetadata { block_size, virtual_disk_size, page83_guid, logical_sector_size, physical_sector_size };
        let metadata_bytes = encode_metadata_region(&meta);

        let next_alloc_offset = BAT_OFFSET
            .checked_add(u64::from(bat_region_len))
            .ok_or_else(|| anyhow::anyhow!("VHDX initial file size overflow"))?;
        file.set_len(next_alloc_offset).with_context(|| format!("sizing VHDX {}", path.display()))?;

        file.seek(SeekFrom::Start(0))?;
        file.write_all(&file_id)?;
        file.seek(SeekFrom::Start(HEADER1_OFFSET))?;
        file.write_all(&header1.encode())?;
        file.seek(SeekFrom::Start(HEADER2_OFFSET))?;
        file.write_all(&header2.encode())?;
        file.seek(SeekFrom::Start(REGION1_OFFSET))?;
        file.write_all(&region_bytes)?;
        file.seek(SeekFrom::Start(REGION2_OFFSET))?;
        file.write_all(&region_bytes)?;
        file.seek(SeekFrom::Start(METADATA_OFFSET))?;
        file.write_all(&metadata_bytes)?;

        let total_entries_usize =
            usize::try_from(total_entries).map_err(|_| anyhow::anyhow!("VHDX BAT entry count exceeds usize"))?;

        Ok(Self {
            file,
            virtual_disk_size,
            logical_sector_size,
            physical_sector_size,
            block_size,
            chunk_ratio,
            bat_offset: BAT_OFFSET,
            bat: vec![0u64; total_entries_usize],
            header: header2,
            active_header_slot: 1,
            next_alloc_offset,
            file_write_guid_bumped: true,
            bat_dirty: false,
            data_dirty: false,
        })
    }

    pub fn open_existing(path: &Path) -> anyhow::Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .with_context(|| format!("opening existing VHDX {}", path.display()))?;
        let file_len = file.metadata().with_context(|| format!("stat {}", path.display()))?.len();
        ensure!(
            file_len >= 3 * ONE_MIB && file_len.is_multiple_of(ONE_MIB),
            "VHDX {} size ({file_len} bytes) must be >= 3 MiB and 1 MiB-aligned",
            path.display()
        );

        let mut sig = [0u8; 8];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut sig)?;
        ensure!(&sig == FILE_ID_SIGNATURE, "{} is not a VHDX file (bad file type signature)", path.display());

        let mut raw_h1 = [0u8; HEADER_LEN];
        file.seek(SeekFrom::Start(HEADER1_OFFSET))?;
        file.read_exact(&mut raw_h1)?;
        let mut raw_h2 = [0u8; HEADER_LEN];
        file.seek(SeekFrom::Start(HEADER2_OFFSET))?;
        file.read_exact(&mut raw_h2)?;

        // MS-VHDX §2.3.1: select the current header strictly by higher SequenceNumber across
        // signature/CRC-valid headers BEFORE semantic validation so a newer active-log header
        // (LogGuid != 0) can never fall back to a stale clean header.
        let h1 = VhdxHeader::parse_crc(&raw_h1);
        let h2 = VhdxHeader::parse_crc(&raw_h2);
        let (header, active_header_slot) = match (h1, h2) {
            (Ok(a), Ok(b)) => {
                ensure!(
                    a.sequence_number != b.sequence_number,
                    "VHDX Header 1 and Header 2 have identical SequenceNumber"
                );
                if b.sequence_number > a.sequence_number { (b, 1u8) } else { (a, 0u8) }
            }
            (Ok(a), Err(_)) => (a, 0u8),
            (Err(_), Ok(b)) => (b, 1u8),
            (Err(e1), Err(e2)) => bail!("both VHDX headers are invalid (H1: {e1:#}; H2: {e2:#})"),
        };
        header.validate(file_len)?;

        let mut raw_r1 = vec![0u8; REGION_TABLE_LEN];
        file.seek(SeekFrom::Start(REGION1_OFFSET))?;
        file.read_exact(&mut raw_r1)?;
        let mut raw_r2 = vec![0u8; REGION_TABLE_LEN];
        file.seek(SeekFrom::Start(REGION2_OFFSET))?;
        file.read_exact(&mut raw_r2)?;

        // Enforce raw equality across CRC-valid region tables BEFORE semantic validation so an
        // unsupported required region or bad entry in one copy cannot silently fall back to the other.
        let r1 = parse_region_table_raw(&raw_r1);
        let r2 = parse_region_table_raw(&raw_r2);
        let raw_region = match (r1, r2) {
            (Ok(a), Ok(b)) => {
                ensure!(a == b, "VHDX Region Table 1 and Region Table 2 disagree");
                a
            }
            (Ok(a), Err(_)) => a,
            (Err(_), Ok(b)) => b,
            (Err(e1), Err(e2)) => bail!("both VHDX region tables are invalid (R1: {e1:#}; R2: {e2:#})"),
        };
        let regions = validate_region_table(raw_region, file_len, header.log_offset, header.log_length)?;

        let meta_region = regions
            .iter()
            .find(|r| r.guid == REGION_METADATA_GUID)
            .ok_or_else(|| anyhow::anyhow!("VHDX region table missing Metadata Region"))?;
        ensure!(
            meta_region.length <= METADATA_LENGTH,
            "VHDX metadata region length {} exceeds MS-VHDX 1 MiB limit ({METADATA_LENGTH})",
            meta_region.length
        );
        let bat_region = regions
            .iter()
            .find(|r| r.guid == REGION_BAT_GUID)
            .ok_or_else(|| anyhow::anyhow!("VHDX region table missing BAT Region"))?;

        let mut meta_raw = vec![0u8; meta_region.length as usize];
        file.seek(SeekFrom::Start(meta_region.file_offset))?;
        file.read_exact(&mut meta_raw)?;
        let meta = parse_metadata_region(&meta_raw)?;

        let (chunk_ratio, _data_blocks, total_entries) =
            vhdx_total_bat_entries(meta.virtual_disk_size, meta.logical_sector_size, meta.block_size)?;
        let bat_bytes = total_entries.checked_mul(8).ok_or_else(|| anyhow::anyhow!("VHDX BAT byte size overflow"))?;
        ensure!(
            bat_bytes <= u64::from(bat_region.length),
            "VHDX BAT region ({} bytes) smaller than required {bat_bytes} bytes",
            bat_region.length
        );

        let total_entries_usize =
            usize::try_from(total_entries).map_err(|_| anyhow::anyhow!("VHDX BAT entry count exceeds usize"))?;
        let mut bat = vec![0u64; total_entries_usize];
        file.seek(SeekFrom::Start(bat_region.file_offset))?;
        let mut chunk_buf = [0u8; 65_536];
        let mut idx = 0usize;
        while idx < total_entries_usize {
            let take = (total_entries_usize - idx).min(chunk_buf.len() / 8);
            let byte_len = take * 8;
            file.read_exact(&mut chunk_buf[..byte_len])?;
            for j in 0..take {
                bat[idx + j] = read_u64_le(&chunk_buf, j * 8);
            }
            idx += take;
        }

        // Collect all fixed metadata/log/region intervals to verify allocated payload blocks never overlap them.
        let mut reserved_ranges: Vec<(u64, u64)> = vec![(0, ONE_MIB)];
        if header.log_length > 0 {
            reserved_ranges.push((header.log_offset, header.log_offset + u64::from(header.log_length)));
        }
        for r in &regions {
            reserved_ranges.push((r.file_offset, r.file_offset + u64::from(r.length)));
        }

        let mut max_end = file_len;
        let mut seen_payload_offsets = BTreeSet::new();
        let stride = chunk_ratio + 1;
        let bs_u64 = u64::from(meta.block_size);

        for (i, &entry) in bat.iter().enumerate() {
            let i_u64 = i as u64;
            let is_sb = (i_u64 + 1).is_multiple_of(stride);
            if is_sb {
                ensure!(
                    entry == 0,
                    "non-zero VHDX sector bitmap BAT entry 0x{entry:016x} at index {i} in dynamic disk"
                );
                continue;
            }
            let state = entry & BAT_STATE_MASK;
            let reserved = entry & BAT_RESERVED_MASK;
            ensure!(reserved == 0, "VHDX BAT entry {i} has non-zero reserved bits (0x{entry:016x})");
            match state {
                PAYLOAD_BLOCK_NOT_PRESENT | PAYLOAD_BLOCK_UNDEFINED | PAYLOAD_BLOCK_ZERO | PAYLOAD_BLOCK_UNMAPPED => {}
                PAYLOAD_BLOCK_FULLY_PRESENT => {
                    let off = entry & BAT_OFFSET_MASK;
                    ensure!(off >= ONE_MIB, "VHDX BAT entry {i} payload offset {off} overlaps header section");
                    let end = off
                        .checked_add(bs_u64)
                        .ok_or_else(|| anyhow::anyhow!("VHDX BAT entry {i} payload end overflow"))?;
                    ensure!(
                        end <= file_len,
                        "VHDX BAT entry {i} payload ({off}..{end}) exceeds file length {file_len}"
                    );
                    for &(rs, re) in &reserved_ranges {
                        ensure!(
                            end <= rs || off >= re,
                            "VHDX BAT entry {i} payload ({off}..{end}) overlaps fixed region ({rs}..{re})"
                        );
                    }
                    ensure!(
                        seen_payload_offsets.insert(off),
                        "duplicate VHDX payload file offset {off} at BAT index {i}"
                    );
                    max_end = max_end.max(end);
                }
                other => bail!("unsupported VHDX payload BAT state {other} at index {i}"),
            }
        }

        // Verify distinct payload blocks do not overlap each other (blocks may be > 1 MiB).
        let mut prev_end = 0u64;
        for off in seen_payload_offsets {
            ensure!(off >= prev_end, "VHDX payload blocks overlap around file offset {off}");
            prev_end = off + bs_u64;
        }

        let next_alloc_offset = align_up(max_end, ONE_MIB)?;

        Ok(Self {
            file,
            virtual_disk_size: meta.virtual_disk_size,
            logical_sector_size: meta.logical_sector_size,
            physical_sector_size: meta.physical_sector_size,
            block_size: meta.block_size,
            chunk_ratio,
            bat_offset: bat_region.file_offset,
            bat,
            header,
            active_header_slot,
            next_alloc_offset,
            file_write_guid_bumped: false,
            bat_dirty: false,
            data_dirty: false,
        })
    }

    pub fn virtual_disk_size(&self) -> u64 {
        self.virtual_disk_size
    }

    pub fn logical_sector_size(&self) -> u32 {
        self.logical_sector_size
    }

    pub fn physical_sector_size(&self) -> u32 {
        self.physical_sector_size
    }

    pub fn block_size(&self) -> u32 {
        self.block_size
    }

    pub fn sequence_number(&self) -> u64 {
        self.header.sequence_number
    }

    pub fn data_write_guid(&self) -> [u8; 16] {
        self.header.data_write_guid
    }

    pub fn allocated_block_count(&self) -> usize {
        self.bat.iter().filter(|&&e| (e & BAT_STATE_MASK) == PAYLOAD_BLOCK_FULLY_PRESENT).count()
    }

    fn payload_entry(&self, block_idx: u64) -> io::Result<(usize, u64)> {
        let bat_idx = usize::try_from(vhdx_bat_index(block_idx, self.chunk_ratio))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "VHDX BAT index overflow"))?;
        let entry = *self
            .bat
            .get(bat_idx)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "VHDX block index out of range"))?;
        Ok((bat_idx, entry))
    }

    fn allocate_block(&mut self, bat_idx: usize) -> io::Result<u64> {
        let block_off = self.next_alloc_offset;
        let bs = u64::from(self.block_size);
        let new_end = block_off
            .checked_add(bs)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "VHDX file offset overflow"))?;
        // Extending strictly beyond previous EOF guarantees the newly allocated block is zero-filled
        // before any partial slice is written into it.
        self.file.set_len(new_end)?;
        self.next_alloc_offset = new_end;
        self.bat[bat_idx] = PAYLOAD_BLOCK_FULLY_PRESENT | block_off;
        self.bat_dirty = true;
        self.data_dirty = true;
        Ok(block_off)
    }

    pub fn read_at(&mut self, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "VHDX read offset overflow"))?;
        if end > self.virtual_disk_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("VHDX read {offset}..{end} exceeds virtual disk size {}", self.virtual_disk_size),
            ));
        }

        let bs = u64::from(self.block_size);
        while !buf.is_empty() {
            let block_idx = offset / bs;
            let in_block = offset % bs;
            let take = usize::try_from((bs - in_block).min(buf.len() as u64)).unwrap_or(buf.len());
            let (_, entry) = self.payload_entry(block_idx)?;
            if (entry & BAT_STATE_MASK) == PAYLOAD_BLOCK_FULLY_PRESENT {
                let file_off = (entry & BAT_OFFSET_MASK) + in_block;
                self.file.seek(SeekFrom::Start(file_off))?;
                self.file.read_exact(&mut buf[..take])?;
            } else {
                buf[..take].fill(0);
            }
            offset += take as u64;
            buf = &mut buf[take..];
        }
        Ok(())
    }

    pub fn write_at(&mut self, mut offset: u64, mut data: &[u8]) -> io::Result<()> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "VHDX write offset overflow"))?;
        if end > self.virtual_disk_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("VHDX write {offset}..{end} exceeds virtual disk size {}", self.virtual_disk_size),
            ));
        }

        let bs = u64::from(self.block_size);
        while !data.is_empty() {
            let block_idx = offset / bs;
            let in_block = offset % bs;
            let take = usize::try_from((bs - in_block).min(data.len() as u64)).unwrap_or(data.len());
            let chunk = &data[..take];
            let (bat_idx, entry) = self.payload_entry(block_idx)?;
            let state = entry & BAT_STATE_MASK;

            if state == PAYLOAD_BLOCK_FULLY_PRESENT {
                let file_off = (entry & BAT_OFFSET_MASK) + in_block;
                self.file.seek(SeekFrom::Start(file_off))?;
                self.file.write_all(chunk)?;
                self.data_dirty = true;
            } else if is_all_zero(chunk) {
                if state != PAYLOAD_BLOCK_NOT_PRESENT {
                    self.bat[bat_idx] = PAYLOAD_BLOCK_NOT_PRESENT;
                    self.bat_dirty = true;
                    self.data_dirty = true;
                }
            } else {
                let block_off = self.allocate_block(bat_idx)?;
                self.file.seek(SeekFrom::Start(block_off + in_block))?;
                self.file.write_all(chunk)?;
            }

            offset += take as u64;
            data = &data[take..];
        }
        Ok(())
    }

    pub fn zero_range(&mut self, mut offset: u64, mut len: u64) -> io::Result<()> {
        let end = offset
            .checked_add(len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "VHDX zero_range offset overflow"))?;
        if end > self.virtual_disk_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("VHDX zero_range {offset}..{end} exceeds virtual disk size {}", self.virtual_disk_size),
            ));
        }

        let bs = u64::from(self.block_size);
        while len > 0 {
            let block_idx = offset / bs;
            let in_block = offset % bs;
            let take = (bs - in_block).min(len);
            let (bat_idx, entry) = self.payload_entry(block_idx)?;
            let state = entry & BAT_STATE_MASK;

            if state == PAYLOAD_BLOCK_FULLY_PRESENT {
                let file_off = (entry & BAT_OFFSET_MASK) + in_block;
                let mut rem = take;
                self.file.seek(SeekFrom::Start(file_off))?;
                while rem > 0 {
                    let n = usize::try_from(rem.min(ZERO_CHUNK.len() as u64)).unwrap_or(ZERO_CHUNK.len());
                    self.file.write_all(&ZERO_CHUNK[..n])?;
                    rem -= n as u64;
                }
                self.data_dirty = true;
            } else if state != PAYLOAD_BLOCK_NOT_PRESENT {
                self.bat[bat_idx] = PAYLOAD_BLOCK_NOT_PRESENT;
                self.bat_dirty = true;
                self.data_dirty = true;
            }

            offset += take;
            len -= take;
        }
        Ok(())
    }

    fn write_bat_to_disk(&mut self) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(self.bat_offset))?;
        let mut buf = [0u8; 65_536];
        let per_chunk = buf.len() / 8;
        for chunk in self.bat.chunks(per_chunk) {
            for (i, &val) in chunk.iter().enumerate() {
                buf[i * 8..i * 8 + 8].copy_from_slice(&val.to_le_bytes());
            }
            self.file.write_all(&buf[..chunk.len() * 8])?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> anyhow::Result<()> {
        if self.bat_dirty {
            self.write_bat_to_disk().context("writing VHDX BAT region")?;
            self.bat_dirty = false;
        }

        if self.data_dirty {
            // Persist payload and BAT updates before advancing header SequenceNumber + DataWriteGuid.
            self.file.sync_all().context("syncing VHDX payload and BAT")?;

            if !self.file_write_guid_bumped {
                self.header.file_write_guid = new_guid_v4()?;
                self.file_write_guid_bumped = true;
            }
            self.header.data_write_guid = new_guid_v4()?;

            // MS-VHDX §2.3.2 alternating header update: write non-current slot first with seq+1,
            // sync, then write the other slot with seq+2 so both headers carry current GUIDs.
            for _ in 0..2 {
                self.header.sequence_number = self
                    .header
                    .sequence_number
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("VHDX header SequenceNumber overflow"))?;
                let next_slot = 1 - self.active_header_slot;
                let slot_off = if next_slot == 0 { HEADER1_OFFSET } else { HEADER2_OFFSET };
                let encoded = self.header.encode();
                self.file.seek(SeekFrom::Start(slot_off))?;
                self.file.write_all(&encoded)?;
                self.file.sync_all().context("syncing VHDX header update")?;
                self.active_header_slot = next_slot;
            }
            self.data_dirty = false;
        } else {
            self.file.sync_all().context("syncing VHDX file")?;
        }
        Ok(())
    }

    pub fn read_partition_layout(&mut self) -> anyhow::Result<DiskLayout> {
        read_partition_layout(self.logical_sector_size, self.virtual_disk_size, |off, buf| self.read_at(off, buf))
    }
}

/// Computes `(virtual_disk_size, partition_length_bytes)` for `VolumeVhdxTarget`'s synthetic
/// 1-partition GPT container (`1 MiB + align_up(volume_size, 1 MiB) + 1 MiB`).
pub fn synthetic_volume_vhdx_geometry(volume_size: u64, logical_sector_size: u32) -> anyhow::Result<(u64, u64)> {
    ensure!(
        logical_sector_size == 512 || logical_sector_size == 4096,
        "VHDX logical sector size must be 512 or 4096 (got {logical_sector_size})"
    );
    ensure!(volume_size > 0, "cannot wrap an empty (0-byte) volume in a VHDX");
    let sector = u64::from(logical_sector_size);
    let part_len = align_up(volume_size, sector)?;
    let aligned_vol = align_up(volume_size, ONE_MIB)?;
    let virtual_disk_size = ONE_MIB
        .checked_add(aligned_vol)
        .and_then(|v| v.checked_add(ONE_MIB))
        .ok_or_else(|| anyhow::anyhow!("synthetic VHDX virtual disk size overflow"))?;
    ensure!(
        virtual_disk_size <= VHDX_MAX_VIRTUAL_DISK_SIZE,
        "synthetic VHDX virtual disk size {virtual_disk_size} exceeds 64 TiB VHDX limit"
    );
    Ok((virtual_disk_size, part_len))
}

fn build_synthetic_volume_layout(
    virtual_disk_size: u64,
    part_len: u64,
    logical_sector_size: u32,
) -> anyhow::Result<DiskLayout> {
    let layout = DiskLayout {
        version: DISK_LAYOUT_VERSION,
        style: PartitionStyle::Gpt,
        disk_size_bytes: virtual_disk_size,
        logical_sector_size,
        physical_sector_size: VHDX_PHYSICAL_SECTOR_SIZE.max(logical_sector_size),
        disk_guid: Some(new_guid_v4()?),
        mbr_signature: None,
        mbr_boot_code_hex: None,
        was_dynamic_system_disk: false,
        partitions: vec![PartitionRecord {
            part_name: "p1_data".to_string(),
            partition_number: 1,
            role: PartitionRole::Data,
            start_offset: ONE_MIB,
            length_bytes: part_len,
            filesystem: None,
            gpt_type_guid: Some(GPT_TYPE_BASIC_DATA),
            gpt_part_guid: Some(new_guid_v4()?),
            gpt_attributes: 0,
            gpt_name: "MesaStrata Browse".to_string(),
            mbr_type: None,
            mbr_bootable: false,
            backup_volume_guid: None,
        }],
    };
    layout.validate()?;
    Ok(layout)
}

fn vhdx_err(e: anyhow::Error) -> strata_blockio::Error {
    strata_blockio::Error::Io(io::Error::other(format!("{e:#}")))
}

/// `RestoreTarget` that wraps a single volume image (`SourceKind::Block` or `Disk --partition`)
/// at offset `1 MiB` inside a synthetic 1-partition GPT dynamic `.vhdx` with CSPRNG-fresh GUIDs.
pub struct VolumeVhdxTarget {
    path: PathBuf,
    logical_sector_size: u32,
    vhdx: Option<VhdxFile>,
    volume_size: u64,
    part_len: u64,
    virtual_disk_size: u64,
    cancel: Arc<AtomicBool>,
}

impl VolumeVhdxTarget {
    pub fn new(path: impl Into<PathBuf>, logical_sector_size: u32, cancel: Arc<AtomicBool>) -> Self {
        Self {
            path: path.into(),
            logical_sector_size,
            vhdx: None,
            volume_size: 0,
            part_len: 0,
            virtual_disk_size: 0,
            cancel,
        }
    }

    pub fn virtual_disk_size(&self) -> u64 {
        self.virtual_disk_size
    }

    fn check_cancel(&self) -> strata_blockio::Result<()> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(strata_blockio::Error::Cancelled);
        }
        Ok(())
    }

    fn vhdx_mut(&mut self) -> strata_blockio::Result<&mut VhdxFile> {
        self.vhdx.as_mut().ok_or_else(|| strata_blockio::Error::Io(io::Error::other("VolumeVhdxTarget not prepared")))
    }
}

impl RestoreTarget for VolumeVhdxTarget {
    fn prepare(&mut self, size_bytes: u64, delta: bool) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        let (virtual_disk_size, part_len) = synthetic_volume_vhdx_geometry(size_bytes, self.logical_sector_size)
            .map_err(|e| strata_blockio::Error::InvalidGeometry(format!("{e:#}")))?;

        let vhdx = if delta && self.path.exists() {
            let mut existing = VhdxFile::open_existing(&self.path).map_err(vhdx_err)?;
            if existing.logical_sector_size() != self.logical_sector_size
                || existing.virtual_disk_size() != virtual_disk_size
            {
                return Err(strata_blockio::Error::InvalidGeometry(format!(
                    "existing VHDX {} geometry (size={}, sector={}) does not match expected synthetic volume VHDX (size={virtual_disk_size}, sector={})",
                    self.path.display(),
                    existing.virtual_disk_size(),
                    existing.logical_sector_size(),
                    self.logical_sector_size,
                )));
            }
            let layout = existing.read_partition_layout().map_err(vhdx_err)?;
            let matches_synth = layout.style == PartitionStyle::Gpt
                && layout.partitions.len() == 1
                && layout.partitions[0].start_offset == ONE_MIB
                && layout.partitions[0].length_bytes == part_len;
            if !matches_synth {
                return Err(strata_blockio::Error::InvalidGeometry(format!(
                    "existing VHDX {} does not have matching synthetic 1-partition GPT layout at 1 MiB..+{part_len}",
                    self.path.display()
                )));
            }
            existing
        } else {
            VhdxFile::create(&self.path, virtual_disk_size, self.logical_sector_size).map_err(vhdx_err)?
        };

        self.volume_size = size_bytes;
        self.part_len = part_len;
        self.virtual_disk_size = virtual_disk_size;
        self.vhdx = Some(vhdx);
        Ok(())
    }

    fn read_padded(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        if offset >= self.volume_size {
            buf.fill(0);
            return Ok(());
        }
        let avail = usize::try_from(self.volume_size - offset).unwrap_or(buf.len()).min(buf.len());
        let disk_off = ONE_MIB
            .checked_add(offset)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("VHDX volume read offset overflow".into()))?;
        self.vhdx_mut()?.read_at(disk_off, &mut buf[..avail])?;
        buf[avail..].fill(0);
        Ok(())
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("VHDX volume write offset overflow".into()))?;
        if end > self.volume_size {
            return Err(strata_blockio::Error::InvalidGeometry(format!(
                "VHDX volume write {offset}..{end} exceeds volume size {}",
                self.volume_size
            )));
        }
        let disk_off = ONE_MIB
            .checked_add(offset)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("VHDX volume disk offset overflow".into()))?;
        self.vhdx_mut()?.write_at(disk_off, data)?;
        Ok(())
    }

    fn zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        let end = offset
            .checked_add(len)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("VHDX volume zero_range overflow".into()))?;
        if end > self.volume_size {
            return Err(strata_blockio::Error::InvalidGeometry(format!(
                "VHDX volume zero_range {offset}..{end} exceeds volume size {}",
                self.volume_size
            )));
        }
        let disk_off = ONE_MIB
            .checked_add(offset)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("VHDX volume disk offset overflow".into()))?;
        self.vhdx_mut()?.zero_range(disk_off, len)?;
        Ok(())
    }

    fn finish(&mut self, size_bytes: u64) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        if size_bytes != self.volume_size {
            return Err(strata_blockio::Error::InvalidGeometry(format!(
                "VHDX finish size {size_bytes} != prepared volume size {}",
                self.volume_size
            )));
        }
        let virtual_disk_size = self.virtual_disk_size;
        let part_len = self.part_len;
        let logical_sector_size = self.logical_sector_size;
        let layout =
            build_synthetic_volume_layout(virtual_disk_size, part_len, logical_sector_size).map_err(vhdx_err)?;
        let tables = build_gpt_tables(&layout, virtual_disk_size).map_err(vhdx_err)?;

        let vhdx = self.vhdx_mut()?;
        if part_len > size_bytes {
            vhdx.zero_range(ONE_MIB + size_bytes, part_len - size_bytes)?;
        }
        vhdx.write_at(0, &tables.primary_region())?;
        vhdx.write_at(tables.backup_entries_offset, &tables.backup_region())?;
        // Keep `self.vhdx` open so callers running `--verify` (`verify_target`) after `finish()`
        // can read back the written volume bytes through `read_padded`.
        vhdx.flush().map_err(vhdx_err)?;
        Ok(())
    }
}

/// `RawDiskBackend` backed by a dynamic `.vhdx` file for whole-disk `SourceKind::Disk` browsing.
pub struct DiskVhdxBackend {
    vhdx: VhdxFile,
    cancel: Arc<AtomicBool>,
}

impl DiskVhdxBackend {
    pub fn create(
        path: &Path,
        disk_size_bytes: u64,
        logical_sector_size: u32,
        cancel: Arc<AtomicBool>,
    ) -> anyhow::Result<Self> {
        let vhdx = VhdxFile::create(path, disk_size_bytes, logical_sector_size)?;
        Ok(Self { vhdx, cancel })
    }

    pub fn open_existing(path: &Path, cancel: Arc<AtomicBool>) -> anyhow::Result<Self> {
        let vhdx = VhdxFile::open_existing(path)?;
        Ok(Self { vhdx, cancel })
    }

    pub fn vhdx(&self) -> &VhdxFile {
        &self.vhdx
    }

    pub fn vhdx_mut(&mut self) -> &mut VhdxFile {
        &mut self.vhdx
    }
}

pub struct VhdxPartitionSliceTarget<'a> {
    backend: &'a mut DiskVhdxBackend,
    part_offset: u64,
    part_len: u64,
}

impl VhdxPartitionSliceTarget<'_> {
    fn check_cancel(&self) -> strata_blockio::Result<()> {
        if self.backend.cancel.load(Ordering::Acquire) {
            return Err(strata_blockio::Error::Cancelled);
        }
        Ok(())
    }
}

impl RestoreTarget for VhdxPartitionSliceTarget<'_> {
    fn prepare(&mut self, size_bytes: u64, _delta: bool) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        if size_bytes != self.part_len {
            return Err(strata_blockio::Error::InvalidGeometry(format!(
                "partition stream size {size_bytes} != layout partition length {}",
                self.part_len
            )));
        }
        Ok(())
    }

    fn read_padded(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        if offset >= self.part_len {
            buf.fill(0);
            return Ok(());
        }
        let avail = usize::try_from(self.part_len - offset).unwrap_or(buf.len()).min(buf.len());
        let disk_off = self
            .part_offset
            .checked_add(offset)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("VHDX partition read offset overflow".into()))?;
        self.backend.vhdx.read_at(disk_off, &mut buf[..avail])?;
        buf[avail..].fill(0);
        Ok(())
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("VHDX partition write overflow".into()))?;
        if end > self.part_len {
            return Err(strata_blockio::Error::InvalidGeometry(format!(
                "VHDX partition write {offset}..{end} exceeds partition length {}",
                self.part_len
            )));
        }
        let disk_off = self.part_offset.checked_add(offset).ok_or_else(|| {
            strata_blockio::Error::InvalidGeometry("VHDX partition write disk offset overflow".into())
        })?;
        self.backend.vhdx.write_at(disk_off, data)?;
        Ok(())
    }

    fn zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        let end = offset
            .checked_add(len)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("VHDX partition zero overflow".into()))?;
        if end > self.part_len {
            return Err(strata_blockio::Error::InvalidGeometry(format!(
                "VHDX partition zero {offset}..{end} exceeds partition length {}",
                self.part_len
            )));
        }
        let disk_off = self
            .part_offset
            .checked_add(offset)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("VHDX partition zero disk offset overflow".into()))?;
        self.backend.vhdx.zero_range(disk_off, len)?;
        Ok(())
    }

    fn finish(&mut self, _size_bytes: u64) -> strata_blockio::Result<()> {
        self.check_cancel()
    }
}

impl RawDiskBackend for DiskVhdxBackend {
    type PartitionTarget<'a> = VhdxPartitionSliceTarget<'a>;

    fn disk_size_bytes(&self) -> u64 {
        self.vhdx.virtual_disk_size()
    }

    fn logical_sector_size(&self) -> u32 {
        self.vhdx.logical_sector_size()
    }

    fn existing_layout(&mut self) -> anyhow::Result<DiskLayout> {
        self.vhdx.read_partition_layout()
    }

    fn wipe_partition_tables(&mut self) -> anyhow::Result<()> {
        let sector = u64::from(self.vhdx.logical_sector_size());
        let disk_size = self.vhdx.virtual_disk_size();
        let pri_bytes = (gpt_first_usable_lba(self.vhdx.logical_sector_size()) * sector).min(disk_size);
        self.vhdx.zero_range(0, pri_bytes).context("zeroing VHDX primary partition table region")?;
        let bkp_bytes = (gpt_backup_reserved_sectors(self.vhdx.logical_sector_size()) * sector).min(disk_size);
        self.vhdx.zero_range(disk_size - bkp_bytes, bkp_bytes).context("zeroing VHDX backup GPT region")?;
        self.flush()
    }

    fn partition_target(&mut self, part: &PartitionRecord) -> anyhow::Result<Self::PartitionTarget<'_>> {
        let end = part.end_offset()?;
        ensure!(
            end <= self.vhdx.virtual_disk_size(),
            "partition {:?} ({}..{end}) exceeds VHDX virtual disk size {}",
            part.part_name,
            part.start_offset,
            self.vhdx.virtual_disk_size()
        );
        Ok(VhdxPartitionSliceTarget { backend: self, part_offset: part.start_offset, part_len: part.length_bytes })
    }

    fn write_partition_tables(&mut self, layout: &DiskLayout) -> anyhow::Result<()> {
        match layout.style {
            PartitionStyle::Gpt => {
                let tables = build_gpt_tables(layout, self.vhdx.virtual_disk_size())?;
                self.vhdx.write_at(0, &tables.primary_region()).context("writing VHDX primary GPT region")?;
                self.vhdx
                    .write_at(tables.backup_entries_offset, &tables.backup_region())
                    .context("writing VHDX backup GPT region")?;
            }
            PartitionStyle::Mbr => {
                let mbr = build_mbr_sector(layout)?;
                self.vhdx.write_at(0, &mbr).context("writing VHDX MBR sector")?;
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> anyhow::Result<()> {
        self.vhdx.flush()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use strata_blockio::hash::{GROUP_BLOCKS, HASH_ZERO, block_count, block_len, canonical_hash, group_hash};
    use strata_blockio::pipe::ReadOp;
    use strata_blockio::restore::{RestoreEvent, RestoreTransport, restore_delta, restore_full};

    use super::*;
    use crate::layout::{GPT_TYPE_ESP, format_guid};
    use crate::plan::{DiskRestoreEngine, DiskRestoreMode, DiskRestoreOptions, DiskRestoreTransport};

    const TEST_BS: u32 = 65_536;

    struct SliceTransport<'a>(&'a [u8]);

    impl SliceTransport<'_> {
        fn l0(&self) -> Vec<[u8; 16]> {
            let bs = TEST_BS as usize;
            let n = block_count(self.0.len() as u64, TEST_BS) as usize;
            (0..n).map(|i| canonical_hash(&self.0[i * bs..((i + 1) * bs).min(self.0.len())])).collect()
        }
    }

    impl RestoreTransport for SliceTransport<'_> {
        fn hash_range(&mut self, level: u8, start_index: u64, count: u32) -> strata_blockio::Result<Vec<[u8; 16]>> {
            let l0 = self.l0();
            let s = start_index as usize;
            let c = count as usize;
            if level == 0 {
                Ok(l0[s..(s + c).min(l0.len())].to_vec())
            } else {
                let l1: Vec<[u8; 16]> = l0.chunks(GROUP_BLOCKS as usize).map(group_hash).collect();
                Ok(l1[s..(s + c).min(l1.len())].to_vec())
            }
        }

        fn stream_full(
            &mut self,
            on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
        ) -> strata_blockio::Result<()> {
            let sz = self.0.len() as u64;
            on_event(RestoreEvent::Ready { size_bytes: sz, block_size: TEST_BS })?;
            let l0 = self.l0();
            let bs = TEST_BS as usize;
            for (i, &h) in l0.iter().enumerate() {
                let off = (i as u64) * u64::from(TEST_BS);
                if h == HASH_ZERO {
                    on_event(RestoreEvent::Op(ReadOp::Discard {
                        offset: off,
                        len: block_len(sz, TEST_BS, i as u64) as u64,
                    }))?;
                } else {
                    let chunk = self.0[i * bs..((i + 1) * bs).min(self.0.len())].to_vec();
                    on_event(RestoreEvent::Op(ReadOp::Extent { offset: off, hashes: vec![h], data: chunk }))?;
                }
            }
            Ok(())
        }

        fn stream_ranges(
            &mut self,
            ranges: &[(u64, u32)],
            on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
        ) -> strata_blockio::Result<()> {
            let sz = self.0.len() as u64;
            on_event(RestoreEvent::Ready { size_bytes: sz, block_size: TEST_BS })?;
            let l0 = self.l0();
            let bs = TEST_BS as usize;
            for &(start, count) in ranges {
                for i in 0..count {
                    let b = (start + u64::from(i)) as usize;
                    let off = (b as u64) * u64::from(TEST_BS);
                    let h = l0[b];
                    if h == HASH_ZERO {
                        on_event(RestoreEvent::Op(ReadOp::Discard {
                            offset: off,
                            len: block_len(sz, TEST_BS, b as u64) as u64,
                        }))?;
                    } else {
                        let chunk = self.0[b * bs..((b + 1) * bs).min(self.0.len())].to_vec();
                        on_event(RestoreEvent::Op(ReadOp::Extent { offset: off, hashes: vec![h], data: chunk }))?;
                    }
                }
            }
            Ok(())
        }
    }

    struct MapDiskTransport(BTreeMap<String, Vec<u8>>);

    impl DiskRestoreTransport for MapDiskTransport {
        type PartTransport<'a> = SliceTransport<'a>;

        fn partition_transport(&mut self, part_name: &str) -> anyhow::Result<Self::PartTransport<'_>> {
            let data = self.0.get(part_name).ok_or_else(|| anyhow::anyhow!("missing partition {part_name}"))?;
            Ok(SliceTransport(data.as_slice()))
        }
    }

    #[test]
    fn crc32c_matches_rfc3720_and_guids_match_spec() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(b""), 0);

        assert_eq!(format_guid(&REGION_METADATA_GUID), "8b7ca206-4790-4b9a-b8fe-575f050f886e");
        assert_eq!(format_guid(&REGION_BAT_GUID), "2dc27766-f623-4200-9d64-115e9bfd4a08");
        assert_eq!(format_guid(&META_FILE_PARAMETERS_GUID), "caa16737-fa36-4d43-b3b6-33f0aa44e76b");
        assert_eq!(format_guid(&META_VIRTUAL_DISK_SIZE_GUID), "2fa54224-cd1b-4876-b211-5dbed83bf4b8");
        assert_eq!(format_guid(&META_PAGE83_DATA_GUID), "beca12ab-b2e6-4523-93ef-c309e000c746");
        assert_eq!(format_guid(&META_LOGICAL_SECTOR_SIZE_GUID), "8141bf1d-a96f-4709-ba47-f233a8faab5f");
        assert_eq!(format_guid(&META_PHYSICAL_SECTOR_SIZE_GUID), "cda348c7-445d-4471-9cc9-e9885251c556");
    }

    #[test]
    fn chunk_ratio_and_multi_chunk_bat_layout_512e_and_4kn() {
        assert_eq!(vhdx_chunk_ratio(512, VHDX_DEFAULT_BLOCK_SIZE).unwrap(), 2048);
        assert_eq!(vhdx_chunk_ratio(4096, VHDX_DEFAULT_BLOCK_SIZE).unwrap(), 16_384);

        // 5 GiB @ 512e, 2 MiB block => 2560 data blocks, 1 interleaved SB slot at BAT index 2048.
        let five_gib = 5 * 1024 * ONE_MIB;
        let (cr, data_blocks, total) = vhdx_total_bat_entries(five_gib, 512, VHDX_DEFAULT_BLOCK_SIZE).unwrap();
        assert_eq!((cr, data_blocks, total), (2048, 2560, 2561));
        assert_eq!(vhdx_bat_index(0, cr), 0);
        assert_eq!(vhdx_bat_index(2047, cr), 2047);
        assert_eq!(vhdx_bat_index(2048, cr), 2049);
        assert_eq!(vhdx_bat_index(2559, cr), 2560);

        // Verify multi-chunk read/write across the SB slot boundary at 4 GiB and reopening cleanly.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("multichunk.vhdx");
        let mut vhdx = VhdxFile::create(&path, five_gib, 512).unwrap();
        assert_eq!(vhdx.sequence_number(), 2);

        let pat0 = vec![0xA1u8; 4096];
        let pat1 = vec![0xB2u8; 4096];
        let four_gib = 4 * 1024 * ONE_MIB;
        // Straddle the 4 GiB chunk boundary (blocks 2047 and 2048) to exercise BAT SB skip.
        vhdx.write_at(four_gib - 2048, &pat0).unwrap();
        vhdx.write_at(four_gib + 4096, &pat1).unwrap();
        vhdx.flush().unwrap();

        let file_len = std::fs::metadata(&path).unwrap().len();
        // 4 MiB fixed regions + 2 allocated 2 MiB payload blocks = 8 MiB on disk for a 5 GiB disk.
        assert_eq!(file_len, 8 * ONE_MIB);

        // Verify raw BAT slot 2048 is the zeroed SB entry and slots 2047 / 2049 hold blocks.
        let mut raw = File::open(&path).unwrap();
        let mut sb_bytes = [0u8; 8];
        raw.seek(SeekFrom::Start(BAT_OFFSET + 2048 * 8)).unwrap();
        raw.read_exact(&mut sb_bytes).unwrap();
        assert_eq!(u64::from_le_bytes(sb_bytes), 0);

        let mut reopened = VhdxFile::open_existing(&path).unwrap();
        assert_eq!(reopened.virtual_disk_size(), five_gib);
        assert_eq!(reopened.logical_sector_size(), 512);
        assert_eq!(reopened.allocated_block_count(), 2);
        assert!(reopened.sequence_number() > 2);

        let mut got0 = vec![0u8; pat0.len()];
        reopened.read_at(four_gib - 2048, &mut got0).unwrap();
        assert_eq!(got0, pat0);
        let mut got1 = vec![0u8; pat1.len()];
        reopened.read_at(four_gib + 4096, &mut got1).unwrap();
        assert_eq!(got1, pat1);
        let mut zeros = vec![0xFFu8; 8192];
        reopened.read_at(100 * ONE_MIB, &mut zeros).unwrap();
        assert!(is_all_zero(&zeros));
    }

    #[test]
    fn container_sparseness_and_header_crc_validation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sparse.vhdx");
        let one_gib = 1024 * ONE_MIB;

        let mut vhdx = VhdxFile::create(&path, one_gib, 4096).unwrap();
        let init_guid = vhdx.data_write_guid();
        let init_seq = vhdx.sequence_number();

        // All-zero writes and zero_range into unallocated blocks must allocate zero payload blocks.
        vhdx.write_at(16 * ONE_MIB, &vec![0u8; 128 * 1024]).unwrap();
        vhdx.zero_range(32 * ONE_MIB, 4 * ONE_MIB).unwrap();
        assert_eq!(vhdx.allocated_block_count(), 0);

        // One non-zero write allocates exactly one 2 MiB block -> 4 MiB fixed + 2 MiB = 6 MiB on disk.
        let marker = b"MESASTRATA-SPARSE-CHECK";
        vhdx.write_at(512 * ONE_MIB + 4096, marker).unwrap();
        vhdx.flush().unwrap();

        assert_eq!(vhdx.allocated_block_count(), 1);
        let on_disk = std::fs::metadata(&path).unwrap().len();
        assert_eq!(on_disk, 6 * ONE_MIB);
        assert_ne!(vhdx.data_write_guid(), init_guid);
        assert!(vhdx.sequence_number() > init_seq);
        drop(vhdx);

        let mut opened = VhdxFile::open_existing(&path).unwrap();
        let mut out = vec![0u8; marker.len()];
        opened.read_at(512 * ONE_MIB + 4096, &mut out).unwrap();
        assert_eq!(out, marker);
        let mut hole = vec![0xAAu8; 65_536];
        opened.read_at(16 * ONE_MIB, &mut hole).unwrap();
        assert!(is_all_zero(&hole));
        drop(opened);

        // Corrupting Header 1 only still opens via Header 2; corrupting both fails CRC-32C check.
        let mut f = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        f.seek(SeekFrom::Start(HEADER1_OFFSET + 100)).unwrap();
        f.write_all(&[0xFF]).unwrap();
        assert!(VhdxFile::open_existing(&path).is_ok());

        f.seek(SeekFrom::Start(HEADER2_OFFSET + 100)).unwrap();
        f.write_all(&[0xFF]).unwrap();
        assert!(VhdxFile::open_existing(&path).is_err());
    }

    #[test]
    fn volume_vhdx_target_synthetic_gpt_and_delta_reopen_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vol.vhdx");
        let cancel = Arc::new(AtomicBool::new(false));

        let vol_size = 3 * ONE_MIB as usize;
        let mut vol_v1 = vec![0u8; vol_size];
        vol_v1[0..512].fill(0x11);
        vol_v1[ONE_MIB as usize..ONE_MIB as usize + 65_536].fill(0x22);
        vol_v1[ONE_MIB as usize + 65_536..ONE_MIB as usize + 2 * 65_536].fill(0x33);
        vol_v1[vol_size - 512..].fill(0x99);

        let mut target = VolumeVhdxTarget::new(&path, 512, Arc::clone(&cancel));
        let st1 = restore_full(&mut SliceTransport(&vol_v1), &mut target).unwrap();
        assert_eq!(st1.size_bytes, vol_size as u64);
        assert_eq!(target.virtual_disk_size(), 5 * ONE_MIB);
        strata_blockio::restore::verify_target(
            &mut SliceTransport(&vol_v1),
            &mut target,
            st1.size_bytes,
            st1.block_size,
            &cancel,
        )
        .unwrap();
        drop(target);

        let mut vhdx = VhdxFile::open_existing(&path).unwrap();
        let layout1 = vhdx.read_partition_layout().unwrap();
        assert_eq!(layout1.style, PartitionStyle::Gpt);
        assert_eq!(layout1.disk_size_bytes, 5 * ONE_MIB);
        assert_eq!(layout1.partitions.len(), 1);
        assert_eq!(layout1.partitions[0].start_offset, ONE_MIB);
        assert_eq!(layout1.partitions[0].length_bytes, vol_size as u64);
        assert_eq!(layout1.partitions[0].gpt_type_guid, Some(GPT_TYPE_BASIC_DATA));

        let mut payload = vec![0u8; vol_size];
        vhdx.read_at(ONE_MIB, &mut payload).unwrap();
        assert_eq!(payload, vol_v1);
        drop(vhdx);

        // Mutate one block and zero another inside group 1, then incrementally refresh via --delta.
        let mut vol_v2 = vol_v1.clone();
        vol_v2[ONE_MIB as usize..ONE_MIB as usize + 65_536].fill(0);
        vol_v2[2 * ONE_MIB as usize..2 * ONE_MIB as usize + 65_536].fill(0x55);

        let mut target2 = VolumeVhdxTarget::new(&path, 512, Arc::clone(&cancel));
        let st2 = restore_delta(&mut SliceTransport(&vol_v2), &mut target2).unwrap();
        assert_eq!(st2.blocks_written, 1);
        assert_eq!(st2.blocks_discarded, 1);
        assert_eq!(st2.blocks_unchanged, 46);
        strata_blockio::restore::verify_target(
            &mut SliceTransport(&vol_v2),
            &mut target2,
            st2.size_bytes,
            st2.block_size,
            &cancel,
        )
        .unwrap();
        drop(target2);

        let mut vhdx2 = VhdxFile::open_existing(&path).unwrap();
        let layout2 = vhdx2.read_partition_layout().unwrap();
        assert_ne!(layout2.disk_guid, layout1.disk_guid);
        assert_ne!(layout2.partitions[0].gpt_part_guid, layout1.partitions[0].gpt_part_guid);
        let mut payload2 = vec![0u8; vol_size];
        vhdx2.read_at(ONE_MIB, &mut payload2).unwrap();
        assert_eq!(payload2, vol_v2);
    }

    #[test]
    fn open_existing_rejects_malformed_alignment_fixed_and_metadata_invariants() {
        let dir = tempfile::tempdir().unwrap();
        let make_valid = |name: &str, logical_ss: u32| -> PathBuf {
            let p = dir.path().join(name);
            let mut v = VhdxFile::create(&p, 8 * ONE_MIB, logical_ss).unwrap();
            v.flush().unwrap();
            p
        };

        // 1. Non-1 MiB-aligned file length rejected.
        let p_unaligned = make_valid("unaligned.vhdx", 512);
        let mut f = OpenOptions::new().append(true).open(&p_unaligned).unwrap();
        f.write_all(&[0u8; 512]).unwrap();
        drop(f);
        assert!(VhdxFile::open_existing(&p_unaligned).is_err());

        // 2. Metadata region length > 1 MiB rejected.
        let p_bigmeta = make_valid("bigmeta.vhdx", 512);
        let mut f = OpenOptions::new().read(true).write(true).open(&p_bigmeta).unwrap();
        f.set_len(5 * ONE_MIB).unwrap();
        let bad_regions = encode_region_table(&[
            RegionEntry {
                guid: REGION_METADATA_GUID,
                file_offset: METADATA_OFFSET,
                length: 2 * METADATA_LENGTH,
                required: 1,
            },
            RegionEntry { guid: REGION_BAT_GUID, file_offset: 4 * ONE_MIB, length: ONE_MIB as u32, required: 1 },
        ]);
        f.seek(SeekFrom::Start(REGION1_OFFSET)).unwrap();
        f.write_all(&bad_regions).unwrap();
        f.seek(SeekFrom::Start(REGION2_OFFSET)).unwrap();
        f.write_all(&bad_regions).unwrap();
        drop(f);
        assert!(VhdxFile::open_existing(&p_bigmeta).is_err());

        // 3. Fixed VHDX (LeaveBlocksAllocated = 1) rejected (dynamic only).
        let p_fixed = make_valid("fixed.vhdx", 512);
        let mut f = OpenOptions::new().read(true).write(true).open(&p_fixed).unwrap();
        // Item 0 (FileParameters) payload sits at METADATA_OFFSET + METADATA_PAYLOAD_START; flags at +4.
        f.seek(SeekFrom::Start(METADATA_OFFSET + u64::from(METADATA_PAYLOAD_START) + 4)).unwrap();
        f.write_all(&1u32.to_le_bytes()).unwrap();
        drop(f);
        assert!(VhdxFile::open_existing(&p_fixed).is_err());

        // 4. PhysicalSectorSize < LogicalSectorSize rejected.
        let p_bad_ss = make_valid("bad_ss.vhdx", 4096);
        let bad_ss_meta = encode_metadata_region(&ParsedMetadata {
            block_size: VHDX_DEFAULT_BLOCK_SIZE,
            virtual_disk_size: 8 * ONE_MIB,
            page83_guid: new_guid_v4().unwrap(),
            logical_sector_size: 4096,
            physical_sector_size: 512,
        });
        let mut f = OpenOptions::new().read(true).write(true).open(&p_bad_ss).unwrap();
        f.seek(SeekFrom::Start(METADATA_OFFSET)).unwrap();
        f.write_all(&bad_ss_meta).unwrap();
        drop(f);
        assert!(VhdxFile::open_existing(&p_bad_ss).is_err());

        // 5. All-zero Page83Data GUID rejected.
        let p_zero_p83 = make_valid("zero_p83.vhdx", 512);
        let zero_p83_meta = encode_metadata_region(&ParsedMetadata {
            block_size: VHDX_DEFAULT_BLOCK_SIZE,
            virtual_disk_size: 8 * ONE_MIB,
            page83_guid: [0u8; 16],
            logical_sector_size: 512,
            physical_sector_size: 4096,
        });
        let mut f = OpenOptions::new().read(true).write(true).open(&p_zero_p83).unwrap();
        f.seek(SeekFrom::Start(METADATA_OFFSET)).unwrap();
        f.write_all(&zero_p83_meta).unwrap();
        drop(f);
        assert!(VhdxFile::open_existing(&p_zero_p83).is_err());
    }

    #[test]
    fn disk_vhdx_backend_roundtrip_through_disk_restore_engine() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk.vhdx");
        let cancel = Arc::new(AtomicBool::new(false));

        let disk_size = 12 * ONE_MIB;
        let orig_disk_guid = new_guid_v4().unwrap();
        let orig_p1_guid = new_guid_v4().unwrap();
        let orig_p2_guid = new_guid_v4().unwrap();

        let layout = DiskLayout {
            version: DISK_LAYOUT_VERSION,
            style: PartitionStyle::Gpt,
            disk_size_bytes: disk_size,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            disk_guid: Some(orig_disk_guid),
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
                    gpt_part_guid: Some(orig_p1_guid),
                    gpt_attributes: 0,
                    gpt_name: "EFI".into(),
                    mbr_type: None,
                    mbr_bootable: false,
                    backup_volume_guid: None,
                },
                PartitionRecord {
                    part_name: "p2_data".into(),
                    partition_number: 2,
                    role: PartitionRole::Data,
                    start_offset: 3 * ONE_MIB,
                    length_bytes: 4 * ONE_MIB,
                    filesystem: Some("NTFS".into()),
                    gpt_type_guid: Some(GPT_TYPE_BASIC_DATA),
                    gpt_part_guid: Some(orig_p2_guid),
                    gpt_attributes: 0,
                    gpt_name: "Data".into(),
                    mbr_type: None,
                    mbr_bootable: false,
                    backup_volume_guid: None,
                },
            ],
        };

        let mut p1 = vec![0u8; 2 * ONE_MIB as usize];
        p1[..65_536].fill(0xE1);
        let mut p2 = vec![0u8; 4 * ONE_MIB as usize];
        p2[..65_536].fill(0xD1);
        p2[3 * ONE_MIB as usize..3 * ONE_MIB as usize + 65_536].fill(0xD2);

        let mut parts = BTreeMap::new();
        parts.insert("p1_esp".to_string(), p1.clone());
        parts.insert("p2_data".to_string(), p2.clone());

        let mut backend = DiskVhdxBackend::create(&path, disk_size, 512, Arc::clone(&cancel)).unwrap();
        let full_opts = DiskRestoreOptions {
            mode: DiskRestoreMode::Full,
            verify: true,
            keep_guids: false,
            run_post_restore: false,
        };
        let st_full =
            DiskRestoreEngine::restore(&mut backend, &mut MapDiskTransport(parts), &layout, &full_opts, &cancel)
                .unwrap();
        assert_eq!(st_full.partitions_restored, 2);
        assert!(st_full.total_verify.is_some());
        assert_ne!(st_full.applied_layout.disk_guid, Some(orig_disk_guid));
        drop(backend);

        // Reopen with DiskVhdxBackend::open_existing and run a delta update on p2_data.
        p2[65_536..131_072].fill(0xD9);
        let mut parts2 = BTreeMap::new();
        parts2.insert("p1_esp".to_string(), p1.clone());
        parts2.insert("p2_data".to_string(), p2.clone());

        let mut backend2 = DiskVhdxBackend::open_existing(&path, Arc::clone(&cancel)).unwrap();
        let delta_opts = DiskRestoreOptions {
            mode: DiskRestoreMode::Delta,
            verify: true,
            keep_guids: false,
            run_post_restore: false,
        };
        let st_delta =
            DiskRestoreEngine::restore(&mut backend2, &mut MapDiskTransport(parts2), &layout, &delta_opts, &cancel)
                .unwrap();
        assert_eq!(st_delta.total_restore.blocks_written, 1);
        assert!(st_delta.total_restore.blocks_unchanged > 0);
        assert!(st_delta.total_verify.is_some());

        let mut got_p1 = vec![0u8; p1.len()];
        let mut got_p2 = vec![0u8; p2.len()];
        backend2.vhdx_mut().read_at(ONE_MIB, &mut got_p1).unwrap();
        backend2.vhdx_mut().read_at(3 * ONE_MIB, &mut got_p2).unwrap();
        assert_eq!(got_p1, p1);
        assert_eq!(got_p2, p2);
    }

    #[test]
    fn open_existing_rejects_newer_active_log_header_and_differing_crc_valid_region_tables() {
        let dir = tempfile::tempdir().unwrap();
        let make_valid = |name: &str| -> PathBuf {
            let p = dir.path().join(name);
            let mut v = VhdxFile::create(&p, 8 * ONE_MIB, 512).unwrap();
            v.flush().unwrap();
            p
        };

        // 1. Newer active-log header (seq=3, LogGuid != 0) must be selected over older clean
        //    header (seq=2, LogGuid == 0) and rejected instead of falling back to seq=2.
        let p_log_h1 = make_valid("newer_log_h1.vhdx");
        let active_log_h = VhdxHeader {
            sequence_number: 3,
            file_write_guid: new_guid_v4().unwrap(),
            data_write_guid: new_guid_v4().unwrap(),
            log_guid: [0xAB; 16],
            log_version: 0,
            version: 1,
            log_length: LOG_LENGTH,
            log_offset: LOG_OFFSET,
        };
        let mut f = OpenOptions::new().read(true).write(true).open(&p_log_h1).unwrap();
        f.seek(SeekFrom::Start(HEADER1_OFFSET)).unwrap();
        f.write_all(&active_log_h.encode()).unwrap();
        drop(f);
        let err = VhdxFile::open_existing(&p_log_h1)
            .err()
            .expect("newer CRC-valid active-log Header 1 must not fall back to older clean Header 2");
        assert!(format!("{err:#}").contains("active un-replayed log"), "{err:#}");

        // Also check mirror slot: Header 1 clean (seq=2) vs Header 2 active log (seq=3).
        let p_log_h2 = make_valid("newer_log_h2.vhdx");
        let clean_h1 = VhdxHeader {
            sequence_number: 2,
            file_write_guid: new_guid_v4().unwrap(),
            data_write_guid: new_guid_v4().unwrap(),
            log_guid: [0u8; 16],
            log_version: 0,
            version: 1,
            log_length: LOG_LENGTH,
            log_offset: LOG_OFFSET,
        };
        let mut f = OpenOptions::new().read(true).write(true).open(&p_log_h2).unwrap();
        f.seek(SeekFrom::Start(HEADER1_OFFSET)).unwrap();
        f.write_all(&clean_h1.encode()).unwrap();
        f.seek(SeekFrom::Start(HEADER2_OFFSET)).unwrap();
        f.write_all(&active_log_h.encode()).unwrap();
        drop(f);
        let err = VhdxFile::open_existing(&p_log_h2)
            .err()
            .expect("newer CRC-valid active-log Header 2 must not fall back to older clean Header 1");
        assert!(format!("{err:#}").contains("active un-replayed log"), "{err:#}");

        // Equal sequence numbers across two CRC-valid headers must fail even if one has active log.
        let p_eq = make_valid("equal_seq_log.vhdx");
        let mut active_seq2 = active_log_h.clone();
        active_seq2.sequence_number = 2;
        let mut f = OpenOptions::new().read(true).write(true).open(&p_eq).unwrap();
        f.seek(SeekFrom::Start(HEADER1_OFFSET)).unwrap();
        f.write_all(&active_seq2.encode()).unwrap();
        drop(f);
        let err = VhdxFile::open_existing(&p_eq)
            .err()
            .expect("identical SequenceNumber across CRC-valid headers must be rejected");
        assert!(format!("{err:#}").contains("identical SequenceNumber"), "{err:#}");

        // 2. Two CRC-valid region tables that disagree (e.g., Region Table 2 carries an extra
        //    unsupported required region) must be rejected instead of falling back to Region Table 1.
        let p_reg = make_valid("differing_regions.vhdx");
        let extra_region_table = encode_region_table(&[
            RegionEntry {
                guid: REGION_METADATA_GUID,
                file_offset: METADATA_OFFSET,
                length: METADATA_LENGTH,
                required: 1,
            },
            RegionEntry { guid: REGION_BAT_GUID, file_offset: BAT_OFFSET, length: ONE_MIB as u32, required: 1 },
            RegionEntry { guid: new_guid_v4().unwrap(), file_offset: 5 * ONE_MIB, length: ONE_MIB as u32, required: 1 },
        ]);
        let mut f = OpenOptions::new().read(true).write(true).open(&p_reg).unwrap();
        f.seek(SeekFrom::Start(REGION2_OFFSET)).unwrap();
        f.write_all(&extra_region_table).unwrap();
        drop(f);
        let err = VhdxFile::open_existing(&p_reg)
            .err()
            .expect("differing CRC-valid region tables must be rejected before semantic validation");
        assert!(format!("{err:#}").contains("disagree"), "{err:#}");

        // Corrupting Region Table 2's CRC (invalid CRC) still recovers cleanly via Region Table 1.
        let mut f = OpenOptions::new().read(true).write(true).open(&p_reg).unwrap();
        f.seek(SeekFrom::Start(REGION2_OFFSET + 16)).unwrap();
        f.write_all(&[0xFF]).unwrap();
        drop(f);
        assert!(VhdxFile::open_existing(&p_reg).is_ok());
    }
}
