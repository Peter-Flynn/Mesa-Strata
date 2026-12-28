// SPDX-License-Identifier: CC0-1.0

//! Versioned `DiskLayout` schema (`layout.json`), mixed-endian UEFI/Win32 GUID helpers,
//! partition role classification, and strict layout validation.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use anyhow::{Context, bail, ensure};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use strata_proto::msg::MAX_LAYOUT_BYTES;
use strata_proto::names::check_name;

pub const DISK_LAYOUT_VERSION: u32 = 1;
pub const MAX_GPT_PARTITIONS: usize = 128;
pub const MAX_MBR_PRIMARY_PARTITIONS: usize = 4;
pub const MBR_BOOT_CODE_LEN: usize = 440;
pub const MBR_BOOT_CODE_HEX_LEN: usize = MBR_BOOT_CODE_LEN * 2;
pub const MIN_SECTOR_SIZE: u32 = 512;
pub const MAX_SECTOR_SIZE: u32 = 65_536;
pub const MAX_PHYSICAL_SECTOR_SIZE: u32 = 1_048_576;

pub const GPT_ENTRY_COUNT: u32 = 128;
pub const GPT_ENTRY_SIZE: u32 = 128;
pub const GPT_ENTRY_ARRAY_BYTES: u64 = (GPT_ENTRY_COUNT as u64) * (GPT_ENTRY_SIZE as u64);
// UEFI GPT PartitionEntry.PartitionName holds 36 UTF-16LE code units (72 bytes).
pub const GPT_MAX_NAME_UTF16_UNITS: usize = 36;
pub const MAX_FILESYSTEM_NAME_LEN: usize = 64;
pub const ONE_MIB: u64 = 1_048_576;

/// Packs canonical UEFI/Microsoft GUID fields into the 16-byte mixed-endian on-disk layout
/// (`d1`, `d2`, `d3` little-endian; `d4` big-endian).
pub const fn guid_from_fields(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> [u8; 16] {
    let b1 = d1.to_le_bytes();
    let b2 = d2.to_le_bytes();
    let b3 = d3.to_le_bytes();
    [b1[0], b1[1], b1[2], b1[3], b2[0], b2[1], b3[0], b3[1], d4[0], d4[1], d4[2], d4[3], d4[4], d4[5], d4[6], d4[7]]
}

pub const GPT_TYPE_ESP: [u8; 16] =
    guid_from_fields(0xc12a_7328, 0xf81f, 0x11d2, [0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b]);
pub const GPT_TYPE_MSR: [u8; 16] =
    guid_from_fields(0xe3c9_e316, 0x0b5c, 0x4db8, [0x81, 0x7d, 0xf9, 0x2d, 0xf0, 0x02, 0x15, 0xae]);
pub const GPT_TYPE_BASIC_DATA: [u8; 16] =
    guid_from_fields(0xebd0_a0a2, 0xb9e5, 0x4433, [0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7]);
pub const GPT_TYPE_WINRE: [u8; 16] =
    guid_from_fields(0xde94_bba4, 0x06d1, 0x4d40, [0xa1, 0x6a, 0xbf, 0xd5, 0x01, 0x79, 0xd6, 0xac]);
pub const GPT_TYPE_LDM_METADATA: [u8; 16] =
    guid_from_fields(0x5808_c8aa, 0x7e8f, 0x42e0, [0x85, 0xd2, 0xe1, 0xe9, 0x04, 0x34, 0xcf, 0xb3]);
pub const GPT_TYPE_LDM_DATA: [u8; 16] =
    guid_from_fields(0xaf9b_60a0, 0x1431, 0x4f62, [0xbc, 0x68, 0x33, 0x11, 0x71, 0x4a, 0x69, 0xad]);
/// Custom MesaStrata Model 1B raw CBT persistence partition type GUID
/// (`{9B7E52C4-3F8A-4D61-A82E-1C4F7B90E352}`). Must match `STRATA_CBT_STORE_TYPE_GUID_BYTES` in
/// `drivers/strata-drv/include/strata_cbt_ioctl.h`.
pub const STRATA_CBT_STORE_TYPE_GUID: [u8; 16] =
    guid_from_fields(0x9b7e_52c4, 0x3f8a, 0x4d61, [0xa8, 0x2e, 0x1c, 0x4f, 0x7b, 0x90, 0xe3, 0x52]);

pub fn valid_logical_sector_size(sector_size: u32) -> bool {
    (MIN_SECTOR_SIZE..=MAX_SECTOR_SIZE).contains(&sector_size) && sector_size.is_power_of_two()
}

pub(crate) fn read_u16_le(slice: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([slice[off], slice[off + 1]])
}

pub(crate) fn read_u32_le(slice: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([slice[off], slice[off + 1], slice[off + 2], slice[off + 3]])
}

pub(crate) fn read_u64_le(slice: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        slice[off],
        slice[off + 1],
        slice[off + 2],
        slice[off + 3],
        slice[off + 4],
        slice[off + 5],
        slice[off + 6],
        slice[off + 7],
    ])
}

pub fn gpt_entry_sectors(logical_sector_size: u32) -> u64 {
    GPT_ENTRY_ARRAY_BYTES.div_ceil(u64::from(logical_sector_size))
}

/// First usable LBA for a standard 128-entry GPT (34 for 512e, 6 for 4Kn).
pub fn gpt_first_usable_lba(logical_sector_size: u32) -> u64 {
    2 + gpt_entry_sectors(logical_sector_size)
}

/// Trailing sectors reserved for the backup partition entry array + backup header (33 for 512e, 5 for 4Kn).
pub fn gpt_backup_reserved_sectors(logical_sector_size: u32) -> u64 {
    1 + gpt_entry_sectors(logical_sector_size)
}

pub fn encode_mbr_boot_code(code: &[u8; MBR_BOOT_CODE_LEN]) -> String {
    let mut out = String::with_capacity(MBR_BOOT_CODE_HEX_LEN);
    for &b in code {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn decode_mbr_boot_code(hex: &str) -> anyhow::Result<[u8; MBR_BOOT_CODE_LEN]> {
    ensure!(
        hex.len() == MBR_BOOT_CODE_HEX_LEN && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "MBR mbrBootCodeHex must be exactly {MBR_BOOT_CODE_HEX_LEN} ASCII hex digits"
    );
    let mut out = [0u8; MBR_BOOT_CODE_LEN];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .with_context(|| format!("invalid hex byte at offset {i} in mbrBootCodeHex"))?;
    }
    Ok(out)
}

pub fn format_guid(raw: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let d2 = u16::from_le_bytes([raw[4], raw[5]]);
    let d3 = u16::from_le_bytes([raw[6], raw[7]]);
    let mut s = String::with_capacity(36);
    let _ = write!(
        s,
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
    );
    s
}

pub fn parse_guid(s: &str) -> anyhow::Result<[u8; 16]> {
    let trimmed = s.strip_prefix('{').and_then(|v| v.strip_suffix('}')).unwrap_or(s);
    let b = trimmed.as_bytes();
    let valid_fmt = b.len() == 36
        && b.iter()
            .enumerate()
            .all(|(i, &c)| if matches!(i, 8 | 13 | 18 | 23) { c == b'-' } else { c.is_ascii_hexdigit() });
    if !valid_fmt {
        bail!("invalid GUID {s:?}: expected xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx");
    }
    let d1 = u32::from_str_radix(&trimmed[0..8], 16).with_context(|| format!("invalid GUID {s:?}"))?;
    let d2 = u16::from_str_radix(&trimmed[9..13], 16).with_context(|| format!("invalid GUID {s:?}"))?;
    let d3 = u16::from_str_radix(&trimmed[14..18], 16).with_context(|| format!("invalid GUID {s:?}"))?;
    let mut d4 = [0u8; 8];
    d4[0] = u8::from_str_radix(&trimmed[19..21], 16).with_context(|| format!("invalid GUID {s:?}"))?;
    d4[1] = u8::from_str_radix(&trimmed[21..23], 16).with_context(|| format!("invalid GUID {s:?}"))?;
    for (i, slot) in d4[2..].iter_mut().enumerate() {
        let off = 24 + i * 2;
        *slot = u8::from_str_radix(&trimmed[off..off + 2], 16).with_context(|| format!("invalid GUID {s:?}"))?;
    }
    Ok(guid_from_fields(d1, d2, d3, d4))
}

/// Generates a CSPRNG RFC 4122 version 4 GUID in mixed-endian UEFI/Win32 byte order.
pub fn new_guid_v4() -> anyhow::Result<[u8; 16]> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("CSPRNG failure generating GUID: {e}"))?;
    // `d3` is little-endian at bytes 6..8, so its high nibble (version 4) lives in byte 7.
    b[7] = (b[7] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(b)
}

mod opt_guid_serde {
    use super::*;

    pub fn serialize<S: Serializer>(val: &Option<[u8; 16]>, s: S) -> Result<S::Ok, S::Error> {
        match val {
            Some(g) => s.serialize_some(&format_guid(g)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 16]>, D::Error> {
        let opt = Option::<String>::deserialize(d)?;
        match opt {
            None => Ok(None),
            Some(text) => parse_guid(&text).map(Some).map_err(serde::de::Error::custom),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PartitionStyle {
    Gpt,
    Mbr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PartitionRole {
    Esp,
    Msr,
    WindowsOs,
    WinRe,
    Data,
    StrataCbtStore,
    RawOther,
}

impl PartitionRole {
    pub fn name_suffix(self) -> &'static str {
        match self {
            PartitionRole::Esp => "esp",
            PartitionRole::Msr => "msr",
            PartitionRole::WindowsOs => "os",
            PartitionRole::WinRe => "winre",
            PartitionRole::Data => "data",
            PartitionRole::StrataCbtStore => "cbtstore",
            PartitionRole::RawOther => "raw",
        }
    }

    /// Returns false for partitions whose raw contents are volatile machine-local metadata
    /// (recorded in `layout.json` for partition-table recreation, but skipped during data upload
    /// and recreated zeroed on full disk restore).
    pub fn has_backup_data(self) -> bool {
        !matches!(self, PartitionRole::StrataCbtStore)
    }
}

pub fn classify_gpt_role(type_guid: [u8; 16], is_windows_os: bool) -> PartitionRole {
    if type_guid == GPT_TYPE_ESP {
        PartitionRole::Esp
    } else if type_guid == GPT_TYPE_MSR {
        PartitionRole::Msr
    } else if type_guid == GPT_TYPE_WINRE {
        PartitionRole::WinRe
    } else if type_guid == STRATA_CBT_STORE_TYPE_GUID {
        PartitionRole::StrataCbtStore
    } else if type_guid == GPT_TYPE_BASIC_DATA {
        if is_windows_os { PartitionRole::WindowsOs } else { PartitionRole::Data }
    } else {
        PartitionRole::RawOther
    }
}

pub fn classify_mbr_role(mbr_type: u8, is_windows_os: bool) -> PartitionRole {
    match mbr_type {
        0xef => PartitionRole::Esp,
        0x27 => PartitionRole::WinRe,
        0x06 | 0x07 | 0x0b | 0x0c | 0x0e => {
            if is_windows_os {
                PartitionRole::WindowsOs
            } else {
                PartitionRole::Data
            }
        }
        _ => PartitionRole::RawOther,
    }
}

pub fn default_part_name(partition_number: u32, role: PartitionRole) -> String {
    format!("p{partition_number}_{}", role.name_suffix())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PartitionRecord {
    pub part_name: String,
    pub partition_number: u32,
    pub role: PartitionRole,
    pub start_offset: u64,
    pub length_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filesystem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_guid_serde")]
    pub gpt_type_guid: Option<[u8; 16]>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_guid_serde")]
    pub gpt_part_guid: Option<[u8; 16]>,
    #[serde(default)]
    pub gpt_attributes: u64,
    #[serde(default)]
    pub gpt_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mbr_type: Option<u8>,
    #[serde(default)]
    pub mbr_bootable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_volume_guid: Option<String>,
}

impl PartitionRecord {
    pub fn end_offset(&self) -> anyhow::Result<u64> {
        self.start_offset
            .checked_add(self.length_bytes)
            .ok_or_else(|| anyhow::anyhow!("partition {:?} offset + length overflows u64", self.part_name))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DiskLayout {
    pub version: u32,
    pub style: PartitionStyle,
    pub disk_size_bytes: u64,
    pub logical_sector_size: u32,
    pub physical_sector_size: u32,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_guid_serde")]
    pub disk_guid: Option<[u8; 16]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mbr_signature: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mbr_boot_code_hex: Option<String>,
    #[serde(default)]
    pub was_dynamic_system_disk: bool,
    pub partitions: Vec<PartitionRecord>,
}

impl DiskLayout {
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            self.version == DISK_LAYOUT_VERSION,
            "unsupported disk layout version {} (expected {DISK_LAYOUT_VERSION})",
            self.version
        );
        ensure!(
            valid_logical_sector_size(self.logical_sector_size),
            "invalid logical_sector_size {} (must be a power of two in {MIN_SECTOR_SIZE}..={MAX_SECTOR_SIZE})",
            self.logical_sector_size
        );
        ensure!(
            self.physical_sector_size.is_power_of_two()
                && self.physical_sector_size >= self.logical_sector_size
                && self.physical_sector_size <= MAX_PHYSICAL_SECTOR_SIZE,
            "invalid physical_sector_size {} (must be a power of two in {}..={MAX_PHYSICAL_SECTOR_SIZE})",
            self.physical_sector_size,
            self.logical_sector_size
        );

        let sector = u64::from(self.logical_sector_size);
        ensure!(
            self.disk_size_bytes > 0 && self.disk_size_bytes.is_multiple_of(sector),
            "disk_size_bytes {} must be > 0 and aligned to logical_sector_size {sector}",
            self.disk_size_bytes
        );
        ensure!(!self.partitions.is_empty(), "disk layout must contain at least one partition");

        let (min_start, max_end, max_parts) = match self.style {
            PartitionStyle::Gpt => {
                let g = self.disk_guid.ok_or_else(|| anyhow::anyhow!("GPT disk layout missing diskGuid"))?;
                ensure!(g != [0u8; 16], "GPT diskGuid must not be all zeros");
                ensure!(self.mbr_boot_code_hex.is_none(), "GPT disk layout must not set mbrBootCodeHex");
                let first_usable_bytes = gpt_first_usable_lba(self.logical_sector_size)
                    .checked_mul(sector)
                    .ok_or_else(|| anyhow::anyhow!("GPT first usable offset overflow"))?;
                let backup_reserved_bytes = gpt_backup_reserved_sectors(self.logical_sector_size)
                    .checked_mul(sector)
                    .ok_or_else(|| anyhow::anyhow!("GPT backup reserved size overflow"))?;
                let usable_end = self.disk_size_bytes.checked_sub(backup_reserved_bytes).ok_or_else(|| {
                    anyhow::anyhow!(
                        "disk_size_bytes {} is too small to hold GPT headers and entry arrays",
                        self.disk_size_bytes
                    )
                })?;
                ensure!(
                    first_usable_bytes < usable_end,
                    "disk_size_bytes {} leaves no usable sectors between primary and backup GPT",
                    self.disk_size_bytes
                );
                (first_usable_bytes, usable_end, MAX_GPT_PARTITIONS)
            }
            PartitionStyle::Mbr => {
                ensure!(self.mbr_signature.is_some(), "MBR disk layout missing mbrSignature");
                if let Some(hex) = &self.mbr_boot_code_hex {
                    ensure!(
                        hex.len() == MBR_BOOT_CODE_HEX_LEN && hex.bytes().all(|b| b.is_ascii_hexdigit()),
                        "MBR mbrBootCodeHex must be exactly {MBR_BOOT_CODE_HEX_LEN} ASCII hex digits"
                    );
                }
                ensure!(
                    self.disk_size_bytes > sector,
                    "disk_size_bytes {} is too small to hold MBR + partitions",
                    self.disk_size_bytes
                );
                (sector, self.disk_size_bytes, MAX_MBR_PRIMARY_PARTITIONS)
            }
        };

        ensure!(
            self.partitions.len() <= max_parts,
            "disk layout has {} partitions, exceeding {:?} limit of {max_parts}",
            self.partitions.len(),
            self.style
        );

        let mut seen_names = BTreeSet::new();
        let mut seen_numbers = BTreeSet::new();
        let mut seen_part_guids = BTreeSet::new();
        let mut ranges: Vec<(u64, u64, &str)> = Vec::with_capacity(self.partitions.len());

        for p in &self.partitions {
            check_name("partition", &p.part_name).map_err(|e| anyhow::anyhow!(e))?;
            ensure!(seen_names.insert(p.part_name.as_str()), "duplicate partition name {:?}", p.part_name);
            ensure!(
                p.partition_number >= 1 && (p.partition_number as usize) <= max_parts,
                "partition {:?} has invalid partitionNumber {} (must be in 1..={max_parts})",
                p.part_name,
                p.partition_number
            );
            ensure!(
                seen_numbers.insert(p.partition_number),
                "duplicate partitionNumber {} on {:?}",
                p.partition_number,
                p.part_name
            );
            ensure!(p.length_bytes > 0, "partition {:?} has zero length", p.part_name);
            ensure!(
                p.start_offset.is_multiple_of(sector) && p.length_bytes.is_multiple_of(sector),
                "partition {:?} ({}..+{}) is not aligned to sector size {sector}",
                p.part_name,
                p.start_offset,
                p.length_bytes
            );
            let end = p.end_offset()?;
            ensure!(
                p.start_offset >= min_start && end <= max_end,
                "partition {:?} ({}..{end}) falls outside usable disk bounds {min_start}..{max_end}",
                p.part_name,
                p.start_offset
            );

            if let Some(vg) = &p.backup_volume_guid {
                ensure!(
                    !vg.contains('\0') && vg.len() <= 128,
                    "partition {:?} has invalid backupVolumeGuid",
                    p.part_name
                );
            }
            if let Some(fs) = &p.filesystem {
                ensure!(
                    !fs.is_empty()
                        && fs.len() <= MAX_FILESYSTEM_NAME_LEN
                        && fs.bytes().all(|b| (0x20..=0x7E).contains(&b)),
                    "partition {:?} has invalid filesystem name (must be 1..={MAX_FILESYSTEM_NAME_LEN} printable ASCII bytes)",
                    p.part_name
                );
            }

            match self.style {
                PartitionStyle::Gpt => {
                    let ty = p
                        .gpt_type_guid
                        .ok_or_else(|| anyhow::anyhow!("GPT partition {:?} missing gptTypeGuid", p.part_name))?;
                    ensure!(ty != [0u8; 16], "GPT partition {:?} has all-zero gptTypeGuid", p.part_name);
                    ensure!(
                        (p.role == PartitionRole::StrataCbtStore) == (ty == STRATA_CBT_STORE_TYPE_GUID),
                        "partition {:?} role {:?} disagrees with gptTypeGuid {} (strataCbtStore requires STRATA_CBT_STORE_TYPE_GUID and vice versa)",
                        p.part_name,
                        p.role,
                        format_guid(&ty)
                    );
                    ensure!(
                        (p.role == PartitionRole::Esp) == (ty == GPT_TYPE_ESP),
                        "partition {:?} role {:?} disagrees with gptTypeGuid {} (esp requires GPT_TYPE_ESP and vice versa)",
                        p.part_name,
                        p.role,
                        format_guid(&ty)
                    );
                    let id = p
                        .gpt_part_guid
                        .ok_or_else(|| anyhow::anyhow!("GPT partition {:?} missing gptPartGuid", p.part_name))?;
                    ensure!(id != [0u8; 16], "GPT partition {:?} has all-zero gptPartGuid", p.part_name);
                    ensure!(seen_part_guids.insert(id), "duplicate gptPartGuid on partition {:?}", p.part_name);
                    ensure!(
                        !p.gpt_name.contains('\0') && p.gpt_name.encode_utf16().count() <= GPT_MAX_NAME_UTF16_UNITS,
                        "GPT partition {:?} gptName exceeds {GPT_MAX_NAME_UTF16_UNITS} UTF-16 code units or contains NUL",
                        p.part_name
                    );
                }
                PartitionStyle::Mbr => {
                    ensure!(
                        p.role != PartitionRole::StrataCbtStore,
                        "MBR partition {:?} cannot have GPT-only role strataCbtStore",
                        p.part_name
                    );
                    ensure!(p.gpt_name.is_empty(), "MBR partition {:?} must not set gptName", p.part_name);
                    let mbr_ty =
                        p.mbr_type.ok_or_else(|| anyhow::anyhow!("MBR partition {:?} missing mbrType", p.part_name))?;
                    ensure!(
                        mbr_ty != 0 && mbr_ty != 0xee && !matches!(mbr_ty, 0x05 | 0x0f | 0x85),
                        "MBR partition {:?} has invalid or unsupported mbrType 0x{mbr_ty:02x}",
                        p.part_name
                    );
                    let start_lba = p.start_offset / sector;
                    let len_lba = p.length_bytes / sector;
                    ensure!(
                        start_lba <= u64::from(u32::MAX)
                            && len_lba <= u64::from(u32::MAX)
                            && start_lba.checked_add(len_lba).is_some_and(|end| end <= u64::from(u32::MAX) + 1),
                        "MBR partition {:?} exceeds 32-bit LBA range",
                        p.part_name
                    );
                }
            }

            ranges.push((p.start_offset, end, p.part_name.as_str()));
        }

        ranges.sort_by_key(|&(start, _, _)| start);
        for pair in ranges.windows(2) {
            let (s0, e0, n0) = pair[0];
            let (s1, e1, n1) = pair[1];
            ensure!(e0 <= s1, "partitions {n0:?} ({s0}..{e0}) and {n1:?} ({s1}..{e1}) overlap");
        }

        Ok(())
    }

    pub fn to_json_bytes(&self) -> anyhow::Result<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).context("serializing DiskLayout to JSON")?;
        ensure!(
            bytes.len() <= MAX_LAYOUT_BYTES,
            "serialized DiskLayout ({} bytes) exceeds MAX_LAYOUT_BYTES ({MAX_LAYOUT_BYTES})",
            bytes.len()
        );
        Ok(bytes)
    }

    pub fn from_json_bytes(raw: &[u8]) -> anyhow::Result<Self> {
        ensure!(
            raw.len() <= MAX_LAYOUT_BYTES,
            "DiskLayout JSON ({} bytes) exceeds MAX_LAYOUT_BYTES ({MAX_LAYOUT_BYTES})",
            raw.len()
        );
        let layout: Self = serde_json::from_slice(raw).context("parsing DiskLayout JSON")?;
        layout.validate()?;
        Ok(layout)
    }
}

/// Synthesizes a clean plain-GPT `DiskLayout` for a Windows Dynamic (LDM) system disk by keeping
/// its non-LDM GPT partitions (ESP/MSR/WinRE) and placing a plain `BasicData` `WindowsOs`
/// partition sized to `os_length_bytes` at the first non-overlapping 1 MiB-aligned gap.
#[allow(clippy::too_many_arguments)]
pub fn synthesize_dynamic_system_layout(
    disk_size_bytes: u64,
    logical_sector_size: u32,
    physical_sector_size: u32,
    disk_guid: Option<[u8; 16]>,
    non_ldm_partitions: Vec<PartitionRecord>,
    os_length_bytes: u64,
    os_filesystem: Option<String>,
    os_volume_guid: String,
) -> anyhow::Result<DiskLayout> {
    ensure!(valid_logical_sector_size(logical_sector_size), "invalid logical_sector_size {logical_sector_size}");
    let sector = u64::from(logical_sector_size);
    ensure!(
        os_length_bytes > 0 && os_length_bytes.is_multiple_of(sector),
        "dynamic OS volume size {os_length_bytes} must be > 0 and sector-aligned ({sector})"
    );
    let align = ONE_MIB.max(sector);

    let first_usable = gpt_first_usable_lba(logical_sector_size)
        .checked_mul(sector)
        .ok_or_else(|| anyhow::anyhow!("GPT first usable offset overflow"))?;
    let backup_reserved = gpt_backup_reserved_sectors(logical_sector_size)
        .checked_mul(sector)
        .ok_or_else(|| anyhow::anyhow!("GPT backup reserved size overflow"))?;
    let usable_end = disk_size_bytes
        .checked_sub(backup_reserved)
        .ok_or_else(|| anyhow::anyhow!("disk_size_bytes {disk_size_bytes} too small for GPT"))?;

    let mut kept: Vec<PartitionRecord> = non_ldm_partitions
        .into_iter()
        .filter(|p| p.gpt_type_guid != Some(GPT_TYPE_LDM_METADATA) && p.gpt_type_guid != Some(GPT_TYPE_LDM_DATA))
        .collect();
    kept.sort_by_key(|p| p.start_offset);

    let mut os_start: Option<u64> = None;
    let mut cursor = first_usable;
    for p in &kept {
        if let Some(candidate) = cursor.checked_next_multiple_of(align)
            && let Some(cand_end) = candidate.checked_add(os_length_bytes)
            && cand_end <= p.start_offset
        {
            os_start = Some(candidate);
            break;
        }
        cursor = cursor.max(p.end_offset()?);
    }
    if os_start.is_none()
        && let Some(candidate) = cursor.checked_next_multiple_of(align)
        && let Some(cand_end) = candidate.checked_add(os_length_bytes)
        && cand_end <= usable_end
    {
        os_start = Some(candidate);
    }
    let start_offset = os_start.ok_or_else(|| {
        anyhow::anyhow!(
            "no 1 MiB-aligned non-overlapping gap of {os_length_bytes} bytes available on dynamic system disk ({disk_size_bytes} bytes)"
        )
    })?;

    let used_numbers: BTreeSet<u32> = kept.iter().map(|p| p.partition_number).collect();
    let os_part_num = (1..=MAX_GPT_PARTITIONS as u32)
        .find(|n| !used_numbers.contains(n))
        .ok_or_else(|| anyhow::anyhow!("dynamic system disk already has {MAX_GPT_PARTITIONS} partitions"))?;

    let used_names: BTreeSet<&str> = kept.iter().map(|p| p.part_name.as_str()).collect();
    let mut part_name = default_part_name(os_part_num, PartitionRole::WindowsOs);
    if used_names.contains(part_name.as_str()) {
        part_name = format!("p{os_part_num}_dyn_os");
    }

    let existing_guids: BTreeSet<[u8; 16]> = kept.iter().filter_map(|p| p.gpt_part_guid).collect();
    let os_guid = loop {
        let g = new_guid_v4()?;
        if !existing_guids.contains(&g) {
            break g;
        }
    };

    kept.push(PartitionRecord {
        part_name,
        partition_number: os_part_num,
        role: PartitionRole::WindowsOs,
        start_offset,
        length_bytes: os_length_bytes,
        filesystem: os_filesystem.or_else(|| Some("NTFS".to_string())),
        gpt_type_guid: Some(GPT_TYPE_BASIC_DATA),
        gpt_part_guid: Some(os_guid),
        gpt_attributes: 0,
        gpt_name: "Basic data partition".to_string(),
        mbr_type: None,
        mbr_bootable: false,
        backup_volume_guid: Some(os_volume_guid),
    });
    kept.sort_by_key(|p| p.start_offset);

    let final_disk_guid = match disk_guid {
        Some(g) if g != [0u8; 16] => g,
        _ => new_guid_v4()?,
    };
    let layout = DiskLayout {
        version: DISK_LAYOUT_VERSION,
        style: PartitionStyle::Gpt,
        disk_size_bytes,
        logical_sector_size,
        physical_sector_size: physical_sector_size.max(logical_sector_size),
        disk_guid: Some(final_disk_guid),
        mbr_signature: None,
        mbr_boot_code_hex: None,
        was_dynamic_system_disk: true,
        partitions: kept,
    };
    layout.validate()?;
    Ok(layout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_roundtrip_and_v4_bits() {
        assert_eq!(format_guid(&GPT_TYPE_ESP), "c12a7328-f81f-11d2-ba4b-00a0c93ec93b");
        assert_eq!(format_guid(&GPT_TYPE_MSR), "e3c9e316-0b5c-4db8-817d-f92df00215ae");
        assert_eq!(format_guid(&GPT_TYPE_BASIC_DATA), "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7");
        assert_eq!(format_guid(&GPT_TYPE_WINRE), "de94bba4-06d1-4d40-a16a-bfd50179d6ac");
        assert_eq!(format_guid(&GPT_TYPE_LDM_METADATA), "5808c8aa-7e8f-42e0-85d2-e1e90434cfb3");
        assert_eq!(format_guid(&GPT_TYPE_LDM_DATA), "af9b60a0-1431-4f62-bc68-3311714a69ad");
        assert_eq!(format_guid(&STRATA_CBT_STORE_TYPE_GUID), "9b7e52c4-3f8a-4d61-a82e-1c4f7b90e352");
        assert_eq!(
            STRATA_CBT_STORE_TYPE_GUID,
            [0xc4, 0x52, 0x7e, 0x9b, 0x8a, 0x3f, 0x61, 0x4d, 0xa8, 0x2e, 0x1c, 0x4f, 0x7b, 0x90, 0xe3, 0x52,]
        );
        assert_eq!(classify_gpt_role(STRATA_CBT_STORE_TYPE_GUID, false), PartitionRole::StrataCbtStore);
        assert!(!PartitionRole::StrataCbtStore.has_backup_data());
        assert!(PartitionRole::Data.has_backup_data());

        assert_eq!(parse_guid("{C12A7328-F81F-11D2-BA4B-00A0C93EC93B}").unwrap(), GPT_TYPE_ESP);
        assert!(parse_guid("not-a-guid").is_err());
        assert!(parse_guid("00000000-0000-0000-aéa-000000000000").is_err());
        assert!(parse_guid("+0000001-+001-+001-+1+1-+1+1+1+1+1+1").is_err());

        for _ in 0..8 {
            let g = new_guid_v4().unwrap();
            let s = format_guid(&g);
            assert_eq!(s.as_bytes()[14], b'4', "expected RFC 4122 v4 nibble in {s}");
            assert!(matches!(s.as_bytes()[19], b'8' | b'9' | b'a' | b'b'), "expected RFC 4122 variant in {s}");
            assert_eq!(parse_guid(&s).unwrap(), g);
        }
    }

    #[test]
    fn json_schema_matches_zfsd_part_name_and_rejects_unknown_fields() {
        let layout = DiskLayout {
            version: DISK_LAYOUT_VERSION,
            style: PartitionStyle::Gpt,
            disk_size_bytes: 64 * ONE_MIB,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            disk_guid: Some(new_guid_v4().unwrap()),
            mbr_signature: None,
            mbr_boot_code_hex: None,
            was_dynamic_system_disk: false,
            partitions: vec![PartitionRecord {
                part_name: "p1_esp".into(),
                partition_number: 1,
                role: PartitionRole::Esp,
                start_offset: ONE_MIB,
                length_bytes: 16 * ONE_MIB,
                filesystem: Some("FAT32".into()),
                gpt_type_guid: Some(GPT_TYPE_ESP),
                gpt_part_guid: Some(new_guid_v4().unwrap()),
                gpt_attributes: 0,
                gpt_name: "EFI system partition".into(),
                mbr_type: None,
                mbr_bootable: false,
                backup_volume_guid: None,
            }],
        };
        let bytes = layout.to_json_bytes().unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("\"partitions\""));
        assert!(text.contains("\"partName\":\"p1_esp\""));
        let decoded = DiskLayout::from_json_bytes(&bytes).unwrap();
        assert_eq!(decoded, layout);

        let with_extra = text.replacen("{", "{\"unknownField\":1,", 1);
        assert!(DiskLayout::from_json_bytes(with_extra.as_bytes()).is_err());

        // GPT layout must reject mbrBootCodeHex.
        let mut bad_gpt = layout.clone();
        bad_gpt.mbr_boot_code_hex = Some("00".repeat(MBR_BOOT_CODE_LEN));
        assert!(bad_gpt.validate().is_err());
    }

    #[test]
    fn mbr_validation_enforces_2tib_ceiling_extended_types_and_boot_code_hex() {
        let base_mbr = |mbr_type: u8, disk_size: u64, start: u64, len: u64, boot_hex: Option<String>| DiskLayout {
            version: DISK_LAYOUT_VERSION,
            style: PartitionStyle::Mbr,
            disk_size_bytes: disk_size,
            logical_sector_size: 512,
            physical_sector_size: 512,
            disk_guid: None,
            mbr_signature: Some(0x1122_3344),
            mbr_boot_code_hex: boot_hex,
            was_dynamic_system_disk: false,
            partitions: vec![PartitionRecord {
                part_name: "p1_data".into(),
                partition_number: 1,
                role: PartitionRole::Data,
                start_offset: start,
                length_bytes: len,
                filesystem: Some("NTFS".into()),
                gpt_type_guid: None,
                gpt_part_guid: None,
                gpt_attributes: 0,
                gpt_name: String::new(),
                mbr_type: Some(mbr_type),
                mbr_bootable: true,
                backup_volume_guid: None,
            }],
        };

        for ext_ty in [0x05u8, 0x0f, 0x85] {
            assert!(base_mbr(ext_ty, 16 * ONE_MIB, ONE_MIB, ONE_MIB, None).validate().is_err());
        }

        // Exact 32-bit LBA ceiling (start_lba=1, len_lba=u32::MAX => end_lba = u32::MAX + 1) succeeds.
        let max_mbr_bytes = (u64::from(u32::MAX) + 1) * 512;
        assert!(base_mbr(0x07, max_mbr_bytes, 512, u64::from(u32::MAX) * 512, None).validate().is_ok());

        // Crossing 2 TiB (start_lba=2, len_lba=u32::MAX => end_lba = u32::MAX + 2) is rejected.
        assert!(base_mbr(0x07, max_mbr_bytes + 512, 1024, u64::from(u32::MAX) * 512, None).validate().is_err());

        // Bad boot code hex length or non-hex digits are rejected.
        assert!(base_mbr(0x07, 16 * ONE_MIB, ONE_MIB, ONE_MIB, Some("aa".repeat(439))).validate().is_err());
        assert!(base_mbr(0x07, 16 * ONE_MIB, ONE_MIB, ONE_MIB, Some("zz".repeat(440))).validate().is_err());
    }

    #[test]
    fn dynamic_system_layout_synthesis_places_os_in_clean_1mib_gap() {
        let disk_size = 512 * ONE_MIB;
        let esp = PartitionRecord {
            part_name: "p1_esp".into(),
            partition_number: 1,
            role: PartitionRole::Esp,
            start_offset: ONE_MIB,
            length_bytes: 100 * ONE_MIB,
            filesystem: Some("FAT32".into()),
            gpt_type_guid: Some(GPT_TYPE_ESP),
            gpt_part_guid: Some(new_guid_v4().unwrap()),
            gpt_attributes: 0,
            gpt_name: "EFI".into(),
            mbr_type: None,
            mbr_bootable: false,
            backup_volume_guid: None,
        };
        let ldm_data = PartitionRecord {
            part_name: "p2_raw".into(),
            partition_number: 2,
            role: PartitionRole::RawOther,
            start_offset: 101 * ONE_MIB,
            length_bytes: 300 * ONE_MIB,
            filesystem: None,
            gpt_type_guid: Some(GPT_TYPE_LDM_DATA),
            gpt_part_guid: Some(new_guid_v4().unwrap()),
            gpt_attributes: 0,
            gpt_name: "LDM".into(),
            mbr_type: None,
            mbr_bootable: false,
            backup_volume_guid: None,
        };
        let winre = PartitionRecord {
            part_name: "p3_winre".into(),
            partition_number: 3,
            role: PartitionRole::WinRe,
            start_offset: 450 * ONE_MIB,
            length_bytes: 50 * ONE_MIB,
            filesystem: Some("NTFS".into()),
            gpt_type_guid: Some(GPT_TYPE_WINRE),
            gpt_part_guid: Some(new_guid_v4().unwrap()),
            gpt_attributes: 0,
            gpt_name: "Recovery".into(),
            mbr_type: None,
            mbr_bootable: false,
            backup_volume_guid: None,
        };

        let synth = synthesize_dynamic_system_layout(
            disk_size,
            512,
            4096,
            Some(new_guid_v4().unwrap()),
            vec![esp, ldm_data, winre],
            256 * ONE_MIB,
            Some("NTFS".into()),
            r"\\?\Volume{11111111-2222-3333-4444-555555555555}\".into(),
        )
        .unwrap();

        assert!(synth.was_dynamic_system_disk);
        assert_eq!(synth.partitions.len(), 3);
        let os = synth.partitions.iter().find(|p| p.role == PartitionRole::WindowsOs).unwrap();
        assert_eq!(os.start_offset, 101 * ONE_MIB);
        assert_eq!(os.length_bytes, 256 * ONE_MIB);
        assert_eq!(os.gpt_type_guid, Some(GPT_TYPE_BASIC_DATA));
        assert_eq!(os.start_offset % ONE_MIB, 0);
    }

    #[test]
    fn cbt_store_role_and_type_guid_require_strict_bijection() {
        let make = |role: PartitionRole, ty: [u8; 16]| DiskLayout {
            version: DISK_LAYOUT_VERSION,
            style: PartitionStyle::Gpt,
            disk_size_bytes: 64 * ONE_MIB,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            disk_guid: Some(new_guid_v4().unwrap()),
            mbr_signature: None,
            mbr_boot_code_hex: None,
            was_dynamic_system_disk: false,
            partitions: vec![PartitionRecord {
                part_name: "p1_store".into(),
                partition_number: 1,
                role,
                start_offset: ONE_MIB,
                length_bytes: 16 * ONE_MIB,
                filesystem: None,
                gpt_type_guid: Some(ty),
                gpt_part_guid: Some(new_guid_v4().unwrap()),
                gpt_attributes: 0,
                gpt_name: "StrataCBT".into(),
                mbr_type: None,
                mbr_bootable: false,
                backup_volume_guid: None,
            }],
        };

        assert!(make(PartitionRole::StrataCbtStore, STRATA_CBT_STORE_TYPE_GUID).validate().is_ok());
        // Forged non-store role carrying STRATA_CBT_STORE_TYPE_GUID must be rejected.
        assert!(make(PartitionRole::RawOther, STRATA_CBT_STORE_TYPE_GUID).validate().is_err());
        assert!(make(PartitionRole::Data, STRATA_CBT_STORE_TYPE_GUID).validate().is_err());
        // Store role carrying any other type GUID must be rejected.
        assert!(make(PartitionRole::StrataCbtStore, GPT_TYPE_BASIC_DATA).validate().is_err());

        // Also reject forged JSON deserialized via `from_json_bytes`.
        let valid_json =
            String::from_utf8(make(PartitionRole::StrataCbtStore, STRATA_CBT_STORE_TYPE_GUID).to_json_bytes().unwrap())
                .unwrap();
        let forged_json = valid_json.replacen("\"strataCbtStore\"", "\"rawOther\"", 1);
        assert!(DiskLayout::from_json_bytes(forged_json.as_bytes()).is_err());
    }

    #[test]
    fn filesystem_and_gpt_name_bounds_enforced() {
        let mut gpt = DiskLayout {
            version: DISK_LAYOUT_VERSION,
            style: PartitionStyle::Gpt,
            disk_size_bytes: 64 * ONE_MIB,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            disk_guid: Some(new_guid_v4().unwrap()),
            mbr_signature: None,
            mbr_boot_code_hex: None,
            was_dynamic_system_disk: false,
            partitions: vec![PartitionRecord {
                part_name: "p1_data".into(),
                partition_number: 1,
                role: PartitionRole::Data,
                start_offset: ONE_MIB,
                length_bytes: 16 * ONE_MIB,
                filesystem: Some("a".repeat(MAX_FILESYSTEM_NAME_LEN)),
                gpt_type_guid: Some(GPT_TYPE_BASIC_DATA),
                gpt_part_guid: Some(new_guid_v4().unwrap()),
                gpt_attributes: 0,
                gpt_name: "Daten Ümlaut 日本語".into(),
                mbr_type: None,
                mbr_bootable: false,
                backup_volume_guid: None,
            }],
        };
        assert!(gpt.validate().is_ok());

        for bad_fs in [
            String::new(),
            "a".repeat(MAX_FILESYSTEM_NAME_LEN + 1),
            "NTFS\x1b[31m".into(),
            "NTFS\r".into(),
            "NTFS\x7f".into(),
            "NTFSé".into(),
        ] {
            let mut bad = gpt.clone();
            bad.partitions[0].filesystem = Some(bad_fs.clone());
            assert!(bad.validate().is_err(), "expected rejection for filesystem {bad_fs:?}");
        }

        // 19 astral emoji = 38 UTF-16 code units (> 36); embedded NUL also rejected.
        for bad_name in ["x".repeat(GPT_MAX_NAME_UTF16_UNITS + 1), "😀".repeat(19), "bad\0name".into()] {
            let mut bad = gpt.clone();
            bad.partitions[0].gpt_name = bad_name.clone();
            assert!(bad.validate().is_err(), "expected rejection for gpt_name {bad_name:?}");
        }

        gpt.partitions[0].filesystem = Some("NTFS".into());
        gpt.partitions[0].gpt_name = "😀".repeat(18); // exact 36 UTF-16 units
        assert!(gpt.validate().is_ok());

        // MBR partitions must not carry a non-empty gptName.
        let mut mbr = DiskLayout {
            version: DISK_LAYOUT_VERSION,
            style: PartitionStyle::Mbr,
            disk_size_bytes: 64 * ONE_MIB,
            logical_sector_size: 512,
            physical_sector_size: 512,
            disk_guid: None,
            mbr_signature: Some(0x1122_3344),
            mbr_boot_code_hex: None,
            was_dynamic_system_disk: false,
            partitions: vec![PartitionRecord {
                part_name: "p1_data".into(),
                partition_number: 1,
                role: PartitionRole::Data,
                start_offset: ONE_MIB,
                length_bytes: 16 * ONE_MIB,
                filesystem: Some("NTFS".into()),
                gpt_type_guid: None,
                gpt_part_guid: None,
                gpt_attributes: 0,
                gpt_name: String::new(),
                mbr_type: Some(0x07),
                mbr_bootable: false,
                backup_volume_guid: None,
            }],
        };
        assert!(mbr.validate().is_ok());
        mbr.partitions[0].gpt_name = "forged".into();
        assert!(mbr.validate().is_err());
    }

    #[test]
    fn gpt_esp_role_and_type_guid_bijection() {
        let make = |role: PartitionRole, type_guid: [u8; 16]| DiskLayout {
            version: DISK_LAYOUT_VERSION,
            style: PartitionStyle::Gpt,
            disk_size_bytes: 64 * ONE_MIB,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            disk_guid: Some(new_guid_v4().unwrap()),
            mbr_signature: None,
            mbr_boot_code_hex: None,
            was_dynamic_system_disk: false,
            partitions: vec![PartitionRecord {
                part_name: "p1_esp".into(),
                partition_number: 1,
                role,
                start_offset: ONE_MIB,
                length_bytes: 16 * ONE_MIB,
                filesystem: Some("FAT32".into()),
                gpt_type_guid: Some(type_guid),
                gpt_part_guid: Some(new_guid_v4().unwrap()),
                gpt_attributes: 0,
                gpt_name: "EFI system partition".into(),
                mbr_type: None,
                mbr_bootable: false,
                backup_volume_guid: None,
            }],
        };

        assert!(make(PartitionRole::Esp, GPT_TYPE_ESP).validate().is_ok());
        assert!(make(PartitionRole::Esp, GPT_TYPE_BASIC_DATA).validate().is_err());
        assert!(make(PartitionRole::Data, GPT_TYPE_ESP).validate().is_err());
        assert!(make(PartitionRole::WindowsOs, GPT_TYPE_ESP).validate().is_err());
        assert!(make(PartitionRole::RawOther, GPT_TYPE_ESP).validate().is_err());

        let valid_json = String::from_utf8(make(PartitionRole::Esp, GPT_TYPE_ESP).to_json_bytes().unwrap()).unwrap();
        let forged_json = valid_json.replacen(&format_guid(&GPT_TYPE_ESP), &format_guid(&GPT_TYPE_BASIC_DATA), 1);
        assert!(DiskLayout::from_json_bytes(forged_json.as_bytes()).is_err());

        // MBR 0xEF ESP partitions have no GPT type GUID and remain valid.
        let mbr_esp = DiskLayout {
            version: DISK_LAYOUT_VERSION,
            style: PartitionStyle::Mbr,
            disk_size_bytes: 64 * ONE_MIB,
            logical_sector_size: 512,
            physical_sector_size: 512,
            disk_guid: None,
            mbr_signature: Some(0x5566_7788),
            mbr_boot_code_hex: None,
            was_dynamic_system_disk: false,
            partitions: vec![PartitionRecord {
                part_name: "p1_esp".into(),
                partition_number: 1,
                role: PartitionRole::Esp,
                start_offset: ONE_MIB,
                length_bytes: 16 * ONE_MIB,
                filesystem: Some("FAT32".into()),
                gpt_type_guid: None,
                gpt_part_guid: None,
                gpt_attributes: 0,
                gpt_name: String::new(),
                mbr_type: Some(0xef),
                mbr_bootable: true,
                backup_volume_guid: None,
            }],
        };
        assert!(mbr_esp.validate().is_ok());
    }
}
