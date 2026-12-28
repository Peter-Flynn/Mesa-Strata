// SPDX-License-Identifier: CC0-1.0

//! WinRE-safe physical disk enumeration, boot-medium detection, volume-to-disk mapping,
//! storage bus / dynamic-disk queries, and full `DRIVE_LAYOUT_INFORMATION_EX` -> `DiskLayout`
//! probing (including dynamic system disk plain-GPT synthesis).

use std::collections::BTreeSet;
use std::mem::{offset_of, size_of};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, bail, ensure};
use windows_sys::Win32::Foundation::{
    ERROR_DEV_NOT_EXIST, ERROR_DEVICE_NOT_CONNECTED, ERROR_DEVICE_REMOVED, ERROR_FILE_NOT_FOUND,
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_FUNCTION, ERROR_MEDIA_CHANGED, ERROR_MORE_DATA, ERROR_NO_MEDIA_IN_DRIVE,
    ERROR_NO_MORE_FILES, ERROR_NOT_READY, ERROR_NOT_SUPPORTED, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    BusType1394, BusTypeAta, BusTypeAtapi, BusTypeFibre, BusTypeFileBackedVirtual, BusTypeMmc, BusTypeNvme,
    BusTypeRAID, BusTypeSCM, BusTypeSas, BusTypeSata, BusTypeScsi, BusTypeSd, BusTypeSpaces, BusTypeUfs, BusTypeUsb,
    BusTypeVirtual, BusTypeiScsi, FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetVolumeInformationW,
    GetVolumeNameForVolumeMountPointW, GetVolumePathNamesForVolumeNameW, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
    QueryDosDeviceW, STORAGE_BUS_TYPE,
};
use windows_sys::Win32::System::Ioctl::{
    DISK_EXTENT, DRIVE_LAYOUT_INFORMATION_EX, DRIVE_LAYOUT_INFORMATION_EX_0, DRIVE_LAYOUT_INFORMATION_GPT,
    DRIVE_LAYOUT_INFORMATION_MBR, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, IOCTL_DISK_GET_PARTITION_INFO_EX,
    PARTITION_INFORMATION_EX, PARTITION_INFORMATION_EX_0, PARTITION_INFORMATION_GPT, PARTITION_INFORMATION_MBR,
    PARTITION_LDM, PARTITION_STYLE_GPT, PARTITION_STYLE_MBR, STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR,
    STORAGE_DEVICE_DESCRIPTOR, StorageAccessAlignmentProperty, StorageDeviceProperty, VOLUME_DISK_EXTENTS,
};

use crate::layout::{
    DISK_LAYOUT_VERSION, DiskLayout, GPT_MAX_NAME_UTF16_UNITS, GPT_TYPE_ESP, GPT_TYPE_LDM_DATA, GPT_TYPE_LDM_METADATA,
    MAX_GPT_PARTITIONS, MAX_MBR_PRIMARY_PARTITIONS, MAX_PHYSICAL_SECTOR_SIZE, MBR_BOOT_CODE_LEN, PartitionRecord,
    PartitionRole, PartitionStyle, STRATA_CBT_STORE_TYPE_GUID, classify_gpt_role, classify_mbr_role, default_part_name,
    encode_mbr_boot_code, format_guid, read_u16_le, read_u32_le, read_u64_le, synthesize_dynamic_system_layout,
    valid_logical_sector_size,
};
use crate::plan::{normalize_win_volume_device, parse_physical_drive_number};
use crate::win::raw_io::{
    FILE_SHARE_ALL, OwnedHandle, OwnedRegKey, PageAlignedBuf, device_io_control, from_wide, last_os_error,
    last_win32_error, open_device, open_existing_raw, query_disk_length, query_sector_size, query_storage_property,
    read_aligned, system_windows_directory, to_wide, win32_io_error,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskExtent {
    pub disk_number: u32,
    pub starting_offset: u64,
    pub extent_length: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskInfo {
    pub disk_number: u32,
    pub device_path: String,
    pub model: String,
    pub vendor: String,
    pub serial: String,
    pub bus_type: String,
    pub removable: bool,
    pub size_bytes: u64,
    pub logical_sector_size: u32,
    pub physical_sector_size: u32,
    pub style: Option<PartitionStyle>,
    pub disk_guid: Option<[u8; 16]>,
    pub mbr_signature: Option<u32>,
    pub is_dynamic: bool,
    pub is_boot_medium: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeOnDisk {
    pub volume_guid: String,
    pub volume_device: String,
    pub disk_number: u32,
    pub starting_offset: u64,
    pub extent_length: u64,
    pub multi_extent: bool,
    pub filesystem: Option<String>,
    pub mount_points: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbedDisk {
    pub info: DiskInfo,
    pub layout: DiskLayout,
    pub volumes: Vec<VolumeOnDisk>,
}

struct VolumeFindHandle(HANDLE);

impl VolumeFindHandle {
    /// # Safety
    ///
    /// `raw` must be `INVALID_HANDLE_VALUE` or a valid handle returned by `FindFirstVolumeW` to be
    /// closed once with `FindVolumeClose`.
    unsafe fn from_raw(raw: HANDLE) -> Option<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE { None } else { Some(Self(raw)) }
    }

    fn as_raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for VolumeFindHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` was returned by `FindFirstVolumeW` and is closed once.
        unsafe {
            FindVolumeClose(self.0);
        }
    }
}

fn words_as_bytes(words: &[u64]) -> &[u8] {
    // SAFETY: `u64` has no uninitialized padding bytes or invalid bit patterns; any `[u64]` slice
    // can be reinterpreted immutably as `[u8]` of length `words.len() * size_of::<u64>()`.
    unsafe { std::slice::from_raw_parts(words.as_ptr().cast::<u8>(), std::mem::size_of_val(words)) }
}

fn read_guid_le(slice: &[u8], off: usize) -> [u8; 16] {
    slice[off..off + 16].try_into().expect("16 bytes")
}

#[allow(non_upper_case_globals)]
fn bus_type_name(bus: STORAGE_BUS_TYPE) -> &'static str {
    match bus {
        BusTypeNvme => "NVMe",
        BusTypeSata => "SATA",
        BusTypeScsi => "SCSI",
        BusTypeSas => "SAS",
        BusTypeAta => "ATA",
        BusTypeAtapi => "ATAPI",
        BusTypeUsb => "USB",
        BusTypeSd => "SD",
        BusTypeMmc => "MMC",
        BusType1394 => "1394",
        BusTypeRAID => "RAID",
        BusTypeiScsi => "iSCSI",
        BusTypeFibre => "Fibre",
        BusTypeVirtual => "Virtual",
        BusTypeFileBackedVirtual => "FileBackedVirtual",
        BusTypeSpaces => "Spaces",
        BusTypeSCM => "SCM",
        BusTypeUfs => "UFS",
        _ => "Unknown",
    }
}

fn extract_ascii_field(buf: &[u8], offset: u32) -> String {
    let off = offset as usize;
    if off == 0 || off >= buf.len() {
        return String::new();
    }
    let tail = &buf[off..];
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    String::from_utf8_lossy(&tail[..end]).trim().to_string()
}

fn query_storage_device_buf(handle: &OwnedHandle, fetch_strings: bool) -> Result<Vec<u8>, u32> {
    let mut buf = vec![0u8; 1024];
    for attempt in 0..2 {
        let returned = query_storage_property(handle, StorageDeviceProperty, &mut buf).map_err(|(err, _)| err)?;
        if fetch_strings && attempt == 0 && returned >= 8 {
            let total_size = read_u32_le(&buf, 4) as usize;
            if total_size > buf.len() && total_size <= 65_536 {
                buf.resize(total_size, 0);
                continue;
            }
        }
        buf.truncate(returned);
        return Ok(buf);
    }
    unreachable!()
}

/// Queries `(STORAGE_BUS_TYPE, removable_media)` from `IOCTL_STORAGE_QUERY_PROPERTY(StorageDeviceProperty)`.
pub fn query_storage_bus(handle: &OwnedHandle) -> anyhow::Result<(STORAGE_BUS_TYPE, bool)> {
    let buf = query_storage_device_buf(handle, false).map_err(|err| {
        anyhow::Error::new(win32_io_error(err)).context("IOCTL_STORAGE_QUERY_PROPERTY(StorageDeviceProperty)")
    })?;
    let min_len = offset_of!(STORAGE_DEVICE_DESCRIPTOR, BusType) + size_of::<STORAGE_BUS_TYPE>();
    ensure!(buf.len() >= min_len, "truncated STORAGE_DEVICE_DESCRIPTOR ({} bytes)", buf.len());
    // Read raw byte rather than transmuting to Rust `bool` in case a driver sets non-0/1 bits.
    let removable = buf[offset_of!(STORAGE_DEVICE_DESCRIPTOR, RemovableMedia)] != 0;
    let bus_type = read_u32_le(&buf, offset_of!(STORAGE_DEVICE_DESCRIPTOR, BusType)) as STORAGE_BUS_TYPE;
    Ok((bus_type, removable))
}

fn query_storage_device_descriptor(handle: &OwnedHandle) -> (String, String, String, String, bool) {
    let Ok(valid) = query_storage_device_buf(handle, true) else {
        return (String::new(), String::new(), String::new(), "Unknown".to_string(), false);
    };
    let min_len = offset_of!(STORAGE_DEVICE_DESCRIPTOR, BusType) + size_of::<STORAGE_BUS_TYPE>();
    if valid.len() < min_len {
        return (String::new(), String::new(), String::new(), "Unknown".to_string(), false);
    }

    // Read raw byte rather than transmuting to Rust `bool` in case a driver sets non-0/1 bits.
    let removable = valid[offset_of!(STORAGE_DEVICE_DESCRIPTOR, RemovableMedia)] != 0;
    let vendor_off = read_u32_le(&valid, offset_of!(STORAGE_DEVICE_DESCRIPTOR, VendorIdOffset));
    let product_off = read_u32_le(&valid, offset_of!(STORAGE_DEVICE_DESCRIPTOR, ProductIdOffset));
    let serial_off = read_u32_le(&valid, offset_of!(STORAGE_DEVICE_DESCRIPTOR, SerialNumberOffset));
    let bus_raw = read_u32_le(&valid, offset_of!(STORAGE_DEVICE_DESCRIPTOR, BusType)) as STORAGE_BUS_TYPE;

    (
        extract_ascii_field(&valid, product_off),
        extract_ascii_field(&valid, vendor_off),
        extract_ascii_field(&valid, serial_off),
        bus_type_name(bus_raw).to_string(),
        removable,
    )
}

pub fn query_sector_sizes(handle: &OwnedHandle) -> (u32, u32) {
    let mut buf = [0u8; size_of::<STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR>()];
    let min_len = offset_of!(STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR, BytesPerPhysicalSector) + size_of::<u32>();
    if let Ok(returned) = query_storage_property(handle, StorageAccessAlignmentProperty, &mut buf)
        && returned >= min_len
    {
        let logical = read_u32_le(&buf, offset_of!(STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR, BytesPerLogicalSector));
        let physical_raw = read_u32_le(&buf, offset_of!(STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR, BytesPerPhysicalSector));
        if valid_logical_sector_size(logical) {
            let physical = if physical_raw.is_power_of_two()
                && physical_raw >= logical
                && physical_raw <= MAX_PHYSICAL_SECTOR_SIZE
            {
                physical_raw
            } else {
                logical
            };
            return (logical, physical);
        }
    }

    let logical = query_sector_size(handle, None);
    (logical, logical)
}

#[derive(Debug)]
struct RawPartitionEntry {
    start_offset: u64,
    length_bytes: u64,
    partition_number: u32,
    gpt_type: Option<[u8; 16]>,
    gpt_id: Option<[u8; 16]>,
    gpt_attributes: u64,
    gpt_name: String,
    mbr_type: Option<u8>,
    mbr_bootable: bool,
}

#[derive(Debug)]
struct RawDriveLayout {
    style: Option<PartitionStyle>,
    disk_guid: Option<[u8; 16]>,
    mbr_signature: Option<u32>,
    is_dynamic: bool,
    entries: Vec<RawPartitionEntry>,
}

fn query_raw_drive_layout(handle: &OwnedHandle, disk_number: u32) -> anyhow::Result<RawDriveLayout> {
    let header_len = offset_of!(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry);
    let elem_len = size_of::<PARTITION_INFORMATION_EX>();
    let mut cap_parts = 16usize;

    loop {
        let buf_len = header_len + cap_parts * elem_len;
        let mut words = vec![0u64; buf_len.div_ceil(8)];
        // SAFETY: `words` is 8-byte aligned and writable for `buf_len` bytes.
        let returned = match unsafe {
            device_io_control(
                handle,
                None,
                IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
                null(),
                0,
                words.as_mut_ptr().cast(),
                buf_len as u32,
            )
        } {
            Ok(n) => (n as usize).min(buf_len),
            Err((ERROR_INSUFFICIENT_BUFFER | ERROR_MORE_DATA, _)) if cap_parts < 512 => {
                cap_parts = (cap_parts * 2).min(512);
                continue;
            }
            Err((err, _)) => {
                return Err(win32_io_error(err))
                    .with_context(|| format!("IOCTL_DISK_GET_DRIVE_LAYOUT_EX(PhysicalDrive{disk_number})"));
            }
        };

        ensure!(
            returned >= header_len,
            "IOCTL_DISK_GET_DRIVE_LAYOUT_EX(PhysicalDrive{disk_number}) returned truncated buffer ({returned} bytes)"
        );
        let bytes = &words_as_bytes(&words)[..returned];
        let style_raw = read_u32_le(bytes, 0) as i32;
        let count = read_u32_le(bytes, 4) as usize;
        let max_fit = (returned - header_len) / elem_len;
        if count > max_fit {
            if count > cap_parts && count <= 512 {
                cap_parts = count;
                continue;
            }
            bail!(
                "IOCTL_DISK_GET_DRIVE_LAYOUT_EX(PhysicalDrive{disk_number}) reported {count} partitions \
                 but returned only {max_fit} ({returned} bytes)"
            );
        }

        let hdr_union_off = offset_of!(DRIVE_LAYOUT_INFORMATION_EX, Anonymous);
        let (style, disk_guid, mbr_signature) = match style_raw {
            PARTITION_STYLE_GPT => {
                let guid_off = hdr_union_off
                    + offset_of!(DRIVE_LAYOUT_INFORMATION_EX_0, Gpt)
                    + offset_of!(DRIVE_LAYOUT_INFORMATION_GPT, DiskId);
                (Some(PartitionStyle::Gpt), Some(read_guid_le(bytes, guid_off)), None)
            }
            PARTITION_STYLE_MBR => {
                let sig_off = hdr_union_off
                    + offset_of!(DRIVE_LAYOUT_INFORMATION_EX_0, Mbr)
                    + offset_of!(DRIVE_LAYOUT_INFORMATION_MBR, Signature);
                (Some(PartitionStyle::Mbr), None, Some(read_u32_le(bytes, sig_off)))
            }
            _ => (None, None, None),
        };

        let start_off_pos = offset_of!(PARTITION_INFORMATION_EX, StartingOffset);
        let len_pos = offset_of!(PARTITION_INFORMATION_EX, PartitionLength);
        let num_pos = offset_of!(PARTITION_INFORMATION_EX, PartitionNumber);
        let union_off = offset_of!(PARTITION_INFORMATION_EX, Anonymous);
        let gpt_base = union_off + offset_of!(PARTITION_INFORMATION_EX_0, Gpt);
        let gpt_type_off = gpt_base + offset_of!(PARTITION_INFORMATION_GPT, PartitionType);
        let gpt_id_off = gpt_base + offset_of!(PARTITION_INFORMATION_GPT, PartitionId);
        let gpt_attr_off = gpt_base + offset_of!(PARTITION_INFORMATION_GPT, Attributes);
        let gpt_name_off = gpt_base + offset_of!(PARTITION_INFORMATION_GPT, Name);

        let mbr_base = union_off + offset_of!(PARTITION_INFORMATION_EX_0, Mbr);
        let mbr_type_off = mbr_base + offset_of!(PARTITION_INFORMATION_MBR, PartitionType);
        let mbr_boot_off = mbr_base + offset_of!(PARTITION_INFORMATION_MBR, BootIndicator);

        let mut is_dynamic = false;
        let mut entries = Vec::with_capacity(count);

        for i in 0..count {
            let entry = &bytes[header_len + i * elem_len..header_len + (i + 1) * elem_len];
            let starting = read_u64_le(entry, start_off_pos) as i64;
            let length = read_u64_le(entry, len_pos) as i64;
            let part_num = read_u32_le(entry, num_pos);

            match style {
                Some(PartitionStyle::Gpt) => {
                    let ptype = read_guid_le(entry, gpt_type_off);
                    if ptype == GPT_TYPE_LDM_METADATA || ptype == GPT_TYPE_LDM_DATA {
                        is_dynamic = true;
                    }
                    if length <= 0 || starting < 0 || ptype == [0u8; 16] {
                        continue;
                    }
                    let pid = read_guid_le(entry, gpt_id_off);
                    let attrs = read_u64_le(entry, gpt_attr_off);
                    let mut name_u16 = [0u16; GPT_MAX_NAME_UTF16_UNITS];
                    for (j, slot) in name_u16.iter_mut().enumerate() {
                        *slot = read_u16_le(entry, gpt_name_off + j * 2);
                    }
                    entries.push(RawPartitionEntry {
                        start_offset: starting as u64,
                        length_bytes: length as u64,
                        partition_number: part_num,
                        gpt_type: Some(ptype),
                        gpt_id: Some(pid),
                        gpt_attributes: attrs,
                        gpt_name: from_wide(&name_u16),
                        mbr_type: None,
                        mbr_bootable: false,
                    });
                }
                Some(PartitionStyle::Mbr) => {
                    let mtype = entry[mbr_type_off];
                    if mtype == PARTITION_LDM as u8 {
                        is_dynamic = true;
                    }
                    if length <= 0 || starting < 0 || mtype == 0 {
                        continue;
                    }
                    let boot = entry[mbr_boot_off] != 0;
                    entries.push(RawPartitionEntry {
                        start_offset: starting as u64,
                        length_bytes: length as u64,
                        partition_number: part_num,
                        gpt_type: None,
                        gpt_id: None,
                        gpt_attributes: 0,
                        gpt_name: String::new(),
                        mbr_type: Some(mtype),
                        mbr_bootable: boot,
                    });
                }
                None => {}
            }
        }

        return Ok(RawDriveLayout { style, disk_guid, mbr_signature, is_dynamic, entries });
    }
}

pub fn is_dynamic_disk(handle: &OwnedHandle, disk_number: u32) -> anyhow::Result<bool> {
    Ok(query_raw_drive_layout(handle, disk_number)?.is_dynamic)
}

pub(crate) fn query_volume_extents_by_handle(
    handle: &OwnedHandle,
    volume_device: &str,
) -> anyhow::Result<Vec<DiskExtent>> {
    let header_len = offset_of!(VOLUME_DISK_EXTENTS, Extents);
    let elem_len = size_of::<DISK_EXTENT>();
    let disk_num_off = offset_of!(DISK_EXTENT, DiskNumber);
    let start_off = offset_of!(DISK_EXTENT, StartingOffset);
    let len_off = offset_of!(DISK_EXTENT, ExtentLength);
    let mut cap_extents = 8usize;

    loop {
        let buf_len = header_len + cap_extents * elem_len;
        let mut words = vec![0u64; buf_len.div_ceil(8)];
        // SAFETY: `words` is 8-byte aligned and writable for `buf_len` bytes.
        let res = unsafe {
            device_io_control(
                handle,
                None,
                IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                null(),
                0,
                words.as_mut_ptr().cast(),
                buf_len as u32,
            )
        };
        let returned = match res {
            Ok(n) => (n as usize).min(buf_len),
            Err((ERROR_MORE_DATA, n)) if (n as usize) >= size_of::<u32>() => {
                let needed = read_u32_le(words_as_bytes(&words), 0) as usize;
                if needed > cap_extents && needed <= 1024 {
                    cap_extents = needed;
                    continue;
                }
                return Err(win32_io_error(ERROR_MORE_DATA))
                    .with_context(|| format!("IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS({volume_device})"));
            }
            Err((ERROR_INSUFFICIENT_BUFFER | ERROR_MORE_DATA, _)) if cap_extents < 1024 => {
                cap_extents = (cap_extents * 2).min(1024);
                continue;
            }
            Err((err, _)) => {
                return Err(win32_io_error(err))
                    .with_context(|| format!("IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS({volume_device})"));
            }
        };

        ensure!(
            returned >= header_len,
            "IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS({volume_device}) returned truncated header ({returned} bytes)"
        );
        let bytes = &words_as_bytes(&words)[..returned];
        let count = read_u32_le(bytes, 0) as usize;
        let max_fit = (returned - header_len) / elem_len;
        if count > max_fit {
            if count > cap_extents && count <= 1024 {
                cap_extents = count;
                continue;
            }
            bail!(
                "IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS({volume_device}) reported {count} extents \
                 but returned only {max_fit} ({returned} bytes)"
            );
        }
        if count == 0 {
            bail!("volume {volume_device} reported zero physical disk extents");
        }
        let mut extents = Vec::with_capacity(count);
        for i in 0..count {
            let ext = &bytes[header_len + i * elem_len..header_len + (i + 1) * elem_len];
            let disk_number = read_u32_le(ext, disk_num_off);
            let starting = read_u64_le(ext, start_off) as i64;
            let extent_length = read_u64_le(ext, len_off) as i64;
            if starting < 0 || extent_length < 0 {
                bail!("volume {volume_device} reported negative extent on disk {disk_number}");
            }
            extents.push(DiskExtent {
                disk_number,
                starting_offset: starting as u64,
                extent_length: extent_length as u64,
            });
        }
        return Ok(extents);
    }
}

pub fn query_volume_extents(volume_device: &str) -> anyhow::Result<Vec<DiskExtent>> {
    let handle = open_device(volume_device, 0, FILE_SHARE_ALL, 0)?;
    query_volume_extents_by_handle(&handle, volume_device)
}

pub(crate) fn verify_volume_is_gpt_esp(volume_device: &str) -> anyhow::Result<()> {
    let handle = open_device(volume_device, 0, FILE_SHARE_ALL, 0)?;
    let info_len = size_of::<PARTITION_INFORMATION_EX>();
    let mut words = vec![0u64; info_len.div_ceil(8)];
    // SAFETY: `handle` is an open volume device handle and `words` is 8-byte aligned and
    // writable for `info_len` bytes matching `PARTITION_INFORMATION_EX`.
    let returned = unsafe {
        device_io_control(
            &handle,
            None,
            IOCTL_DISK_GET_PARTITION_INFO_EX,
            null(),
            0,
            words.as_mut_ptr().cast(),
            info_len as u32,
        )
    }
    .map_err(|(err, _)| {
        anyhow::Error::new(win32_io_error(err)).context(format!("IOCTL_DISK_GET_PARTITION_INFO_EX({volume_device})"))
    })?;
    ensure!(
        (returned as usize) >= info_len,
        "IOCTL_DISK_GET_PARTITION_INFO_EX({volume_device}) returned truncated buffer ({returned} < {info_len} bytes)"
    );
    let bytes = &words_as_bytes(&words)[..info_len];
    let style_raw = read_u32_le(bytes, offset_of!(PARTITION_INFORMATION_EX, PartitionStyle)) as i32;
    ensure!(
        style_raw == PARTITION_STYLE_GPT,
        "refusing post-restore boot repair: on-disk boot volume {volume_device} partition style is {style_raw}, \
         expected GPT ({PARTITION_STYLE_GPT})"
    );
    let gpt_type_off = offset_of!(PARTITION_INFORMATION_EX, Anonymous)
        + offset_of!(PARTITION_INFORMATION_EX_0, Gpt)
        + offset_of!(PARTITION_INFORMATION_GPT, PartitionType);
    let ptype = read_guid_le(bytes, gpt_type_off);
    ensure!(
        ptype == GPT_TYPE_ESP,
        "refusing post-restore boot repair: on-disk boot volume {volume_device} has GPT partition type {}, \
         expected ESP ({})",
        format_guid(&ptype),
        format_guid(&GPT_TYPE_ESP)
    );
    Ok(())
}

pub fn drive_letter_from_path(s: &str) -> Option<char> {
    let trimmed = s.trim();
    let rest = trimmed.strip_prefix(r"\\?\").or_else(|| trimmed.strip_prefix(r"\\.\")).unwrap_or(trimmed);
    let b = rest.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        Some((b[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

/// Resolves a volume mount point (such as `C:\` or `\\?\Volume{uuid}\`) to its canonical
/// `\\?\Volume{<lowercase-uuid>}\` GUID path via `GetVolumeNameForVolumeMountPointW`.
pub fn volume_guid_for_mount_point(mount_point: &str) -> anyhow::Result<String> {
    let wide_mount = to_wide(mount_point);
    let mut out = [0u16; 128];
    // SAFETY: `wide_mount` is NUL-terminated UTF-16 and `out` has capacity `out.len()` code units.
    if unsafe { GetVolumeNameForVolumeMountPointW(wide_mount.as_ptr(), out.as_mut_ptr(), out.len() as u32) } == 0 {
        return Err(last_os_error()).with_context(|| format!("GetVolumeNameForVolumeMountPointW({mount_point})"));
    }
    let resolved = from_wide(&out);
    let Some(dev) = normalize_win_volume_device(&resolved).filter(|d| d.starts_with(r"\\?\Volume{")) else {
        bail!("resolved volume path {resolved:?} for {mount_point:?} is not a canonical \\\\?\\Volume{{uuid}}\\ path");
    };
    Ok(format!(r"{dev}\"))
}

pub fn resolve_drive_volume_guid(letter: char) -> Option<String> {
    volume_guid_for_mount_point(&format!("{letter}:\\")).ok()
}

fn add_drive_letter_disks(letter: char, out: &mut BTreeSet<u32>) {
    if let Some(guid) = resolve_drive_volume_guid(letter) {
        let dev = guid.trim_end_matches('\\');
        if let Ok(exts) = query_volume_extents(dev) {
            for ext in exts {
                out.insert(ext.disk_number);
            }
        }
    }
    let dev_letter = format!(r"\\.\{letter}:");
    if let Ok(exts) = query_volume_extents(&dev_letter) {
        for ext in exts {
            out.insert(ext.disk_number);
        }
    }
}

/// Returns the canonical `\\?\Volume{uuid}\` GUID of the running Windows system volume (if backed
/// by a standard volume rather than a WinPE RAM disk).
pub fn system_os_volume_guid() -> Option<String> {
    let win_dir = system_windows_directory().ok()?;
    let letter = drive_letter_from_path(&win_dir)?;
    resolve_drive_volume_guid(letter)
}

pub(crate) fn pe_boot_ramdisk_drive_letter() -> Option<char> {
    let key = OwnedRegKey::open_hklm_read(r"SYSTEM\CurrentControlSet\Control")?;
    let pe_src = key.query_string("PEBootRamdiskSourceDrive").ok().flatten()?.value;
    drive_letter_from_path(&pe_src)
}

/// Collects protected drive letters backing the running Windows OS, WinPE/WinRE RAM-disk source
/// USB (`PEBootRamdiskSourceDrive`), or the running executable itself, paired with a human reason.
pub fn boot_drive_letters() -> Vec<(char, &'static str)> {
    let mut out = Vec::new();
    if let Ok(win_dir) = system_windows_directory()
        && let Some(letter) = drive_letter_from_path(&win_dir)
    {
        out.push((letter, "live Windows system volume"));
    }
    if let Some(sys_drive) = std::env::var_os("SystemDrive")
        && let Some(letter) = drive_letter_from_path(&sys_drive.to_string_lossy())
    {
        out.push((letter, "SystemDrive"));
    }
    if let Some(letter) = pe_boot_ramdisk_drive_letter() {
        out.push((letter, "WinRE boot medium (PEBootRamdiskSourceDrive)"));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(letter) = drive_letter_from_path(&exe.to_string_lossy())
    {
        out.push((letter, "running recovery executable volume"));
    }
    out
}

/// Detects physical disk numbers backing the live Windows OS, WinPE/WinRE RAM-disk source USB
/// (`PEBootRamdiskSourceDrive`), or the running recovery binary itself so restore targets refuse
/// to overwrite the boot/recovery medium.
pub fn detect_boot_disk_numbers() -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    for (letter, _) in boot_drive_letters() {
        add_drive_letter_disks(letter, &mut out);
    }
    out
}

fn enumerate_physical_drive_numbers() -> anyhow::Result<Vec<u32>> {
    let mut cap = 65_536usize;
    let buf = loop {
        let mut tmp = vec![0u16; cap];
        // SAFETY: Passing null `lpDeviceName` lists all DOS device names into `tmp`.
        let n = unsafe { QueryDosDeviceW(null(), tmp.as_mut_ptr(), tmp.len() as u32) };
        if n > 0 {
            tmp.truncate(n as usize);
            break tmp;
        }
        let err = last_win32_error();
        if err == ERROR_INSUFFICIENT_BUFFER && cap < 4 * 1024 * 1024 {
            cap *= 2;
            continue;
        }
        return Err(win32_io_error(err)).context("QueryDosDeviceW(NULL)");
    };

    let mut nums = BTreeSet::new();
    for part in buf.split(|&c| c == 0) {
        if part.is_empty() {
            break;
        }
        let name = String::from_utf16_lossy(part);
        if let Some(num) = parse_physical_drive_number(&name) {
            nums.insert(num);
        }
    }
    Ok(nums.into_iter().collect())
}

fn probe_disk_info_from_handle(
    handle: &OwnedHandle,
    disk_number: u32,
    boot_disks: &BTreeSet<u32>,
) -> anyhow::Result<(DiskInfo, Option<RawDriveLayout>)> {
    let device_path = format!(r"\\.\PhysicalDrive{disk_number}");
    let size_bytes = query_disk_length(handle, None, &device_path)?;
    let (model, vendor, serial, bus_type, removable) = query_storage_device_descriptor(handle);
    let (logical_sector_size, physical_sector_size) = query_sector_sizes(handle);
    let raw_layout = query_raw_drive_layout(handle, disk_number).ok();
    let (style, disk_guid, mbr_signature, is_dynamic) = match &raw_layout {
        Some(l) => (l.style, l.disk_guid, l.mbr_signature, l.is_dynamic),
        None => (None, None, None, false),
    };
    let info = DiskInfo {
        disk_number,
        device_path,
        model,
        vendor,
        serial,
        bus_type,
        removable,
        size_bytes,
        logical_sector_size,
        physical_sector_size,
        style,
        disk_guid,
        mbr_signature,
        is_dynamic,
        is_boot_medium: boot_disks.contains(&disk_number),
    };
    Ok((info, raw_layout))
}

pub fn enumerate_physical_disks() -> anyhow::Result<Vec<DiskInfo>> {
    let nums = enumerate_physical_drive_numbers()?;
    let boot_disks = detect_boot_disk_numbers();
    let mut disks = Vec::with_capacity(nums.len());

    for disk_number in nums {
        let device_path = format!(r"\\.\PhysicalDrive{disk_number}");
        let handle = match open_existing_raw(&device_path, GENERIC_READ, FILE_SHARE_ALL, 0) {
            Ok(h) => h,
            Err(ERROR_FILE_NOT_FOUND | ERROR_NOT_READY | ERROR_NO_MEDIA_IN_DRIVE) => continue,
            Err(_) => match open_existing_raw(&device_path, 0, FILE_SHARE_ALL, 0) {
                Ok(h) => h,
                Err(e) => {
                    log::debug!("skipping {device_path}: CreateFileW error {e}");
                    continue;
                }
            },
        };
        match probe_disk_info_from_handle(&handle, disk_number, &boot_disks) {
            Ok((info, _)) if info.size_bytes > 0 => disks.push(info),
            Ok(_) => {}
            Err(e) => log::debug!("skipping {device_path}: {e:#}"),
        }
    }

    Ok(disks)
}

pub(crate) struct CbtStorePartitionOnDisk {
    pub(crate) disk_number: u32,
    pub(crate) start_offset: u64,
    pub(crate) length_bytes: u64,
    pub(crate) partition_guid: [u8; 16],
}

fn is_benign_layout_probe_error(err: &anyhow::Error) -> bool {
    err.chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>())
        .and_then(|ioe| ioe.raw_os_error())
        .map(|code| code as u32)
        .is_some_and(|code| {
            matches!(
                code,
                ERROR_FILE_NOT_FOUND
                    | ERROR_NOT_READY
                    | ERROR_NO_MEDIA_IN_DRIVE
                    | ERROR_DEV_NOT_EXIST
                    | ERROR_DEVICE_NOT_CONNECTED
                    | ERROR_DEVICE_REMOVED
                    | ERROR_MEDIA_CHANGED
                    | ERROR_INVALID_FUNCTION
                    | ERROR_NOT_SUPPORTED
            )
        })
}

// Scans all attached GPT physical disks (including boot disks, since WinRE booted from an internal
// recovery partition flags Disk 0 as `is_boot_medium`) strictly read-only for partitions carrying
// `STRATA_CBT_STORE_TYPE_GUID`, failing closed on unexpected layout-query errors.
pub(crate) fn find_cbt_store_partitions(cancel: &AtomicBool) -> anyhow::Result<Vec<CbtStorePartitionOnDisk>> {
    if cancel.load(Ordering::Acquire) {
        return Err(strata_blockio::Error::Cancelled.into());
    }
    let nums = enumerate_physical_drive_numbers()?;
    let mut out = Vec::new();

    for disk_number in nums {
        if cancel.load(Ordering::Acquire) {
            return Err(strata_blockio::Error::Cancelled.into());
        }
        let device_path = format!(r"\\.\PhysicalDrive{disk_number}");
        let handle = match open_existing_raw(&device_path, GENERIC_READ, FILE_SHARE_ALL, 0) {
            Ok(h) => h,
            Err(
                ERROR_FILE_NOT_FOUND
                | ERROR_NOT_READY
                | ERROR_NO_MEDIA_IN_DRIVE
                | ERROR_DEV_NOT_EXIST
                | ERROR_DEVICE_NOT_CONNECTED
                | ERROR_DEVICE_REMOVED
                | ERROR_MEDIA_CHANGED,
            ) => continue,
            Err(err) => {
                return Err(win32_io_error(err))
                    .with_context(|| format!("opening {device_path} read-only to scan for Model 1B CBT store"));
            }
        };
        let raw = match query_raw_drive_layout(&handle, disk_number) {
            Ok(r) => r,
            Err(e) if is_benign_layout_probe_error(&e) => {
                log::debug!("skipping {device_path} during Model 1B CBT store scan: {e:#}");
                continue;
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("querying drive layout on {device_path} while scanning for Model 1B CBT store")
                });
            }
        };
        if raw.style != Some(PartitionStyle::Gpt) {
            continue;
        }
        for entry in raw.entries {
            if entry.gpt_type == Some(STRATA_CBT_STORE_TYPE_GUID) {
                out.push(CbtStorePartitionOnDisk {
                    disk_number,
                    start_offset: entry.start_offset,
                    length_bytes: entry.length_bytes,
                    partition_guid: entry.gpt_id.unwrap_or([0u8; 16]),
                });
            }
        }
    }

    Ok(out)
}

pub fn query_volume_filesystem(volume_root: &str) -> Option<String> {
    if volume_root.is_empty() {
        return None;
    }
    let root_w = if volume_root.ends_with('\\') { to_wide(volume_root) } else { to_wide(&format!(r"{volume_root}\")) };
    let mut fs_name = [0u16; 64];
    // SAFETY: `root_w` is NUL-terminated UTF-16 and `fs_name` is writable for `fs_name.len()` code units.
    let ok = unsafe {
        GetVolumeInformationW(
            root_w.as_ptr(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            fs_name.as_mut_ptr(),
            fs_name.len() as u32,
        )
    };
    if ok == 0 {
        return None;
    }
    let fs = from_wide(&fs_name);
    if fs.is_empty() { None } else { Some(fs) }
}

pub fn query_volume_mount_points(vol_guid: &str) -> Vec<String> {
    if vol_guid.is_empty() {
        return Vec::new();
    }
    let vol_w = if vol_guid.ends_with('\\') { to_wide(vol_guid) } else { to_wide(&format!(r"{vol_guid}\")) };
    let mut buf = vec![0u16; 260];
    let mut needed = 0u32;
    loop {
        // SAFETY: `vol_w` is NUL-terminated UTF-16 and `buf` is writable for `buf.len()` code units.
        let ok = unsafe {
            GetVolumePathNamesForVolumeNameW(vol_w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32, &mut needed)
        };
        if ok != 0 {
            break;
        }
        if last_win32_error() == ERROR_MORE_DATA && (needed as usize) > buf.len() && needed <= 65_536 {
            buf.resize(needed as usize, 0);
            continue;
        }
        return Vec::new();
    }
    let used = (needed as usize).min(buf.len());
    let mut out = Vec::new();
    for entry in buf[..used].split(|&c| c == 0) {
        if entry.is_empty() {
            break;
        }
        out.push(String::from_utf16_lossy(entry));
    }
    out
}

pub fn enumerate_volumes_on_disk(disk_number: u32) -> anyhow::Result<Vec<VolumeOnDisk>> {
    let mut name_buf = [0u16; 128];
    // SAFETY: `name_buf` is writable for `name_buf.len()` UTF-16 code units.
    let raw = unsafe { FindFirstVolumeW(name_buf.as_mut_ptr(), name_buf.len() as u32) };
    // SAFETY: `raw` was returned by `FindFirstVolumeW` and is closed by `VolumeFindHandle::drop`.
    let Some(find_h) = (unsafe { VolumeFindHandle::from_raw(raw) }) else {
        if last_win32_error() == ERROR_NO_MORE_FILES {
            return Ok(Vec::new());
        }
        return Err(last_os_error()).context("FindFirstVolumeW");
    };

    let mut volumes = Vec::new();
    loop {
        let vol_guid = from_wide(&name_buf);
        let vol_dev = vol_guid.trim_end_matches('\\').to_string();
        if let Ok(extents) = query_volume_extents(&vol_dev) {
            let multi_extent = extents.len() > 1;
            let mut matched = false;
            let mut fs_cache: Option<Option<String>> = None;
            let mut mounts_cache: Option<Vec<String>> = None;
            for ext in extents {
                if ext.disk_number == disk_number {
                    if !matched {
                        fs_cache = Some(query_volume_filesystem(&vol_guid));
                        mounts_cache = Some(query_volume_mount_points(&vol_guid));
                        matched = true;
                    }
                    volumes.push(VolumeOnDisk {
                        volume_guid: vol_guid.clone(),
                        volume_device: vol_dev.clone(),
                        disk_number: ext.disk_number,
                        starting_offset: ext.starting_offset,
                        extent_length: ext.extent_length,
                        multi_extent,
                        filesystem: fs_cache.as_ref().and_then(|o| o.clone()),
                        mount_points: mounts_cache.clone().unwrap_or_default(),
                    });
                }
            }
        }

        name_buf.fill(0);
        // SAFETY: `find_h` is an open volume find handle and `name_buf` is writable for its length.
        let ok = unsafe { FindNextVolumeW(find_h.as_raw(), name_buf.as_mut_ptr(), name_buf.len() as u32) };
        if ok == 0 {
            let err = last_win32_error();
            if err == ERROR_NO_MORE_FILES {
                break;
            }
            return Err(win32_io_error(err)).context("FindNextVolumeW");
        }
    }

    volumes.sort_by_key(|v| v.starting_offset);
    Ok(volumes)
}

fn alloc_partition_number(
    preferred: u32,
    slot_hint: u32,
    max_parts: u32,
    used: &mut BTreeSet<u32>,
) -> anyhow::Result<u32> {
    if (1..=max_parts).contains(&preferred) && used.insert(preferred) {
        return Ok(preferred);
    }
    if (1..=max_parts).contains(&slot_hint) && used.insert(slot_hint) {
        return Ok(slot_hint);
    }
    for n in 1..=max_parts {
        if used.insert(n) {
            return Ok(n);
        }
    }
    bail!("partition count exceeds limit {max_parts}");
}

pub fn probe_disk_layout(disk_number: u32, allow_dynamic_system: bool) -> anyhow::Result<ProbedDisk> {
    let device_path = format!(r"\\.\PhysicalDrive{disk_number}");
    let handle = open_device(&device_path, GENERIC_READ, FILE_SHARE_ALL, 0)?;
    let boot_disks = detect_boot_disk_numbers();
    let (info, raw_layout) = probe_disk_info_from_handle(&handle, disk_number, &boot_disks)?;
    let raw = raw_layout.ok_or_else(|| {
        anyhow::anyhow!("PhysicalDrive{disk_number} has no readable GPT or MBR partition table (RAW/uninitialized)")
    })?;
    let volumes = enumerate_volumes_on_disk(disk_number)?;
    let sys_vol_guid = system_os_volume_guid();

    let is_sys_vol =
        |v: &VolumeOnDisk| -> bool { sys_vol_guid.as_deref().is_some_and(|s| v.volume_guid.eq_ignore_ascii_case(s)) };

    if raw.is_dynamic {
        if !allow_dynamic_system {
            bail!(
                "PhysicalDrive{disk_number} is a Windows Dynamic Disk (LDM); configure individual volumes or enable dynamic system disk capture"
            );
        }
        ensure!(
            raw.style == Some(PartitionStyle::Gpt),
            "PhysicalDrive{disk_number} is a dynamic MBR disk; only GPT dynamic system disks are supported"
        );
        let os_vol = volumes.iter().find(|v| is_sys_vol(v)).ok_or_else(|| {
            anyhow::anyhow!(
                "PhysicalDrive{disk_number} is a Dynamic Disk (LDM) without the running Windows system volume"
            )
        })?;
        let os_handle = open_device(&os_vol.volume_device, GENERIC_READ, FILE_SHARE_ALL, 0)
            .with_context(|| format!("opening dynamic OS volume {} to determine total length", os_vol.volume_device))?;
        let os_len = query_disk_length(&os_handle, None, &os_vol.volume_device)?;

        let mut non_ldm = Vec::new();
        let mut used_numbers = BTreeSet::new();
        for (idx, entry) in raw.entries.iter().enumerate() {
            let Some(type_bytes) = entry.gpt_type else { continue };
            if type_bytes == GPT_TYPE_LDM_METADATA || type_bytes == GPT_TYPE_LDM_DATA {
                continue;
            }
            let part_bytes = entry.gpt_id.unwrap_or([0u8; 16]);
            let pnum = alloc_partition_number(
                entry.partition_number,
                (idx + 1) as u32,
                MAX_GPT_PARTITIONS as u32,
                &mut used_numbers,
            )?;
            let matched_vol = volumes.iter().find(|v| v.starting_offset == entry.start_offset);
            let role = classify_gpt_role(type_bytes, false);
            let (filesystem, backup_volume_guid) = if role == PartitionRole::StrataCbtStore {
                (None, None)
            } else {
                (matched_vol.and_then(|v| v.filesystem.clone()), matched_vol.map(|v| v.volume_guid.clone()))
            };
            non_ldm.push(PartitionRecord {
                part_name: default_part_name(pnum, role),
                partition_number: pnum,
                role,
                start_offset: entry.start_offset,
                length_bytes: entry.length_bytes,
                filesystem,
                gpt_type_guid: Some(type_bytes),
                gpt_part_guid: Some(part_bytes),
                gpt_attributes: entry.gpt_attributes,
                gpt_name: entry.gpt_name.clone(),
                mbr_type: None,
                mbr_bootable: false,
                backup_volume_guid,
            });
        }

        let layout = synthesize_dynamic_system_layout(
            info.size_bytes,
            info.logical_sector_size,
            info.physical_sector_size,
            raw.disk_guid,
            non_ldm,
            os_len,
            os_vol.filesystem.clone(),
            os_vol.volume_guid.clone(),
        )?;
        return Ok(ProbedDisk { info, layout, volumes });
    }

    let style = raw.style.ok_or_else(|| {
        anyhow::anyhow!("PhysicalDrive{disk_number} has unsupported or uninitialized partition style")
    })?;
    let max_parts = match style {
        PartitionStyle::Gpt => MAX_GPT_PARTITIONS as u32,
        PartitionStyle::Mbr => MAX_MBR_PRIMARY_PARTITIONS as u32,
    };

    let mut used_numbers = BTreeSet::new();
    let mut partitions = Vec::with_capacity(raw.entries.len());
    for (idx, entry) in raw.entries.iter().enumerate() {
        if style == PartitionStyle::Mbr {
            if matches!(entry.mbr_type, Some(0x05 | 0x0f | 0x85)) {
                bail!("PhysicalDrive{disk_number}: MBR extended/logical partitions are not supported");
            }
            ensure!(
                partitions.len() < MAX_MBR_PRIMARY_PARTITIONS,
                "PhysicalDrive{disk_number}: MBR disk has more than {MAX_MBR_PRIMARY_PARTITIONS} primary partitions"
            );
        }

        let matched_vol = volumes.iter().find(|v| v.starting_offset == entry.start_offset);
        let is_os = matched_vol.is_some_and(is_sys_vol);
        let pnum = alloc_partition_number(entry.partition_number, (idx + 1) as u32, max_parts, &mut used_numbers)?;

        let (role, gpt_type_guid, gpt_part_guid, mbr_type) = match style {
            PartitionStyle::Gpt => {
                let tg = entry.gpt_type.ok_or_else(|| anyhow::anyhow!("missing GPT type GUID"))?;
                let pg = entry.gpt_id.ok_or_else(|| anyhow::anyhow!("missing GPT partition GUID"))?;
                (classify_gpt_role(tg, is_os), Some(tg), Some(pg), None)
            }
            PartitionStyle::Mbr => {
                let mt = entry.mbr_type.ok_or_else(|| anyhow::anyhow!("missing MBR partition type"))?;
                (classify_mbr_role(mt, is_os), None, None, Some(mt))
            }
        };
        let (filesystem, backup_volume_guid) = if role == PartitionRole::StrataCbtStore {
            (None, None)
        } else {
            (matched_vol.and_then(|v| v.filesystem.clone()), matched_vol.map(|v| v.volume_guid.clone()))
        };

        partitions.push(PartitionRecord {
            part_name: default_part_name(pnum, role),
            partition_number: pnum,
            role,
            start_offset: entry.start_offset,
            length_bytes: entry.length_bytes,
            filesystem,
            gpt_type_guid,
            gpt_part_guid,
            gpt_attributes: entry.gpt_attributes,
            gpt_name: entry.gpt_name.clone(),
            mbr_type,
            mbr_bootable: entry.mbr_bootable,
            backup_volume_guid,
        });
    }

    let mbr_boot_code_hex = if style == PartitionStyle::Mbr {
        let sector_len = info.logical_sector_size as usize;
        let mut lba0_buf = PageAlignedBuf::new(sector_len).context("allocating MBR LBA-0 read buffer")?;
        let got = read_aligned(&handle, &info.device_path, 0, &mut lba0_buf, sector_len)
            .with_context(|| format!("reading MBR LBA 0 bootstrap code from {}", info.device_path))?;
        ensure!(
            got >= MBR_BOOT_CODE_LEN,
            "short MBR LBA 0 read on {}: got {got} bytes (need >= {MBR_BOOT_CODE_LEN})",
            info.device_path
        );
        let boot_code: [u8; MBR_BOOT_CODE_LEN] =
            lba0_buf.as_slice()[..MBR_BOOT_CODE_LEN].try_into().expect("440 bytes");
        if boot_code.iter().any(|&b| b != 0) { Some(encode_mbr_boot_code(&boot_code)) } else { None }
    } else {
        None
    };

    partitions.sort_by_key(|p| p.start_offset);
    let layout = DiskLayout {
        version: DISK_LAYOUT_VERSION,
        style,
        disk_size_bytes: info.size_bytes,
        logical_sector_size: info.logical_sector_size,
        physical_sector_size: info.physical_sector_size,
        disk_guid: raw.disk_guid,
        mbr_signature: raw.mbr_signature,
        mbr_boot_code_hex,
        was_dynamic_system_disk: false,
        partitions,
    };
    layout.validate()?;
    Ok(ProbedDisk { info, layout, volumes })
}
