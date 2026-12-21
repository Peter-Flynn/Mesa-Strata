//! Zero-subprocess volume admission refusals: BitLocker (WMI COM + raw `-FVE-FS-`),
//! removable bus types (`BusTypeUsb`, `BusTypeSd`, removable `BusTypeMmc`), TCG Opal
//! hardware locking (NVMe/SCSI `0xA2` and SATA `0x5C`/`0x5D`), and dynamic-disk (LDM) detection.

use std::collections::BTreeSet;
use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::ptr::{null, null_mut};

use anyhow::{Context, bail};
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_FUNCTION, ERROR_IO_DEVICE, ERROR_MORE_DATA, ERROR_NOT_SUPPORTED,
    FVE_E_LOCKED_VOLUME, GENERIC_READ, GENERIC_WRITE,
};
use windows_sys::Win32::Storage::FileSystem::{
    BusType1394, BusTypeAta, BusTypeAtapi, BusTypeFibre, BusTypeFileBackedVirtual, BusTypeMmc, BusTypeNvme,
    BusTypeRAID, BusTypeSCM, BusTypeSas, BusTypeSata, BusTypeScsi, BusTypeSd, BusTypeSpaces, BusTypeUfs, BusTypeUsb,
    BusTypeVirtual, BusTypeiScsi, FILE_BEGIN, FILE_FLAG_NO_BUFFERING, GetVolumeNameForVolumeMountPointW,
    IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, PARTITION_LDM_DATA_GUID, PARTITION_LDM_METADATA_GUID, ReadFile,
    STORAGE_BUS_TYPE, SetFilePointerEx,
};
use windows_sys::Win32::Storage::IscsiDisc::{
    ATA_FLAGS_DATA_IN, ATA_FLAGS_USE_DMA, ATA_PASS_THROUGH_DIRECT, IOCTL_ATA_PASS_THROUGH_DIRECT,
    IOCTL_SCSI_PASS_THROUGH_DIRECT, SCSI_IOCTL_DATA_IN, SCSI_PASS_THROUGH_DIRECT,
};
use windows_sys::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, CoCreateInstance, CoSetProxyBlanket, EOAC_NONE, RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
    RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows_sys::Win32::System::Ioctl::{
    DISK_EXTENT, DRIVE_LAYOUT_INFORMATION_EX, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, IOCTL_STORAGE_QUERY_PROPERTY,
    PARTITION_INFORMATION_EX, PARTITION_INFORMATION_EX_0, PARTITION_INFORMATION_GPT, PARTITION_INFORMATION_MBR,
    PARTITION_LDM, PARTITION_STYLE_GPT, PARTITION_STYLE_MBR, PropertyStandardQuery, STORAGE_ADAPTER_DESCRIPTOR,
    STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY, StorageAdapterProperty, StorageDeviceProperty,
    VOLUME_DISK_EXTENTS,
};
use windows_sys::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE};
use windows_sys::Win32::System::Variant::{
    VARIANT, VT_BSTR, VT_I2, VT_I4, VT_INT, VT_UI1, VT_UI2, VT_UI4, VT_UINT, VariantClear, VariantInit,
};
use windows_sys::Win32::System::Wmi::{
    WBEM_E_INVALID_NAMESPACE, WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_INFINITE, WBEM_S_FALSE,
    WbemLocator,
};
use windows_sys::core::{BSTR, GUID, HRESULT, PCWSTR, w};

use strata_disk::PartitionRole;
use strata_disk::win::ProbedDisk;

use crate::config::normalize_volume;
use crate::opal_parse::parse_level0_discovery;
use crate::win::{
    BStr, ComGuard, ComPtr, FILE_SHARE_ALL, OwnedHandle, PageAlignedBuf, device_io_control, format_hresult, from_wide,
    last_os_error, open_device, to_wide, win32_io_error,
};

const FVE_SIGNATURE: &[u8; 8] = b"-FVE-FS-";
const OPAL_DISCOVERY_BYTES: usize = 2048;
const SCSI_STATUS_GOOD: u8 = 0x00;
const SCSI_STATUS_CHECK_CONDITION: u8 = 0x02;
const SCSI_SENSE_ILLEGAL_REQUEST: u8 = 0x05;
const ATA_STATUS_ERR: u8 = 0x01;
const ATA_ERROR_ABRT: u8 = 0x04;
const ATA_CMD_TRUSTED_RECEIVE_PIO: u8 = 0x5C;
const ATA_CMD_TRUSTED_RECEIVE_DMA: u8 = 0x5D;
const SCSI_OP_SECURITY_PROTOCOL_IN: u8 = 0xA2;
const TCG_SECURITY_PROTOCOL: u8 = 0x01;

// Verified against MinGW-w64 `wbemcli.h`.
const IID_IWBEM_LOCATOR: GUID = GUID::from_u128(0xdc12a687_737f_11cf_884d_00aa004b2e24);

#[repr(C)]
struct IWbemLocator {
    vtbl: *const IWbemLocatorVtbl,
}

#[repr(C)]
struct IWbemLocatorVtbl {
    query_interface: unsafe extern "system" fn(*mut IWbemLocator, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut IWbemLocator) -> u32,
    release: unsafe extern "system" fn(*mut IWbemLocator) -> u32,
    connect_server: unsafe extern "system" fn(
        *mut IWbemLocator,
        BSTR,
        BSTR,
        BSTR,
        BSTR,
        i32,
        BSTR,
        *mut c_void,
        *mut *mut IWbemServices,
    ) -> HRESULT,
}

#[repr(C)]
struct IWbemServices {
    vtbl: *const IWbemServicesVtbl,
}

#[repr(C)]
struct IWbemServicesVtbl {
    query_interface: unsafe extern "system" fn(*mut IWbemServices, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut IWbemServices) -> u32,
    release: unsafe extern "system" fn(*mut IWbemServices) -> u32,
    _open_namespace: *const c_void,
    _cancel_async_call: *const c_void,
    _query_object_sink: *const c_void,
    _get_object: *const c_void,
    _get_object_async: *const c_void,
    _put_class: *const c_void,
    _put_class_async: *const c_void,
    _delete_class: *const c_void,
    _delete_class_async: *const c_void,
    _create_class_enum: *const c_void,
    _create_class_enum_async: *const c_void,
    _put_instance: *const c_void,
    _put_instance_async: *const c_void,
    _delete_instance: *const c_void,
    _delete_instance_async: *const c_void,
    _create_instance_enum: *const c_void,
    _create_instance_enum_async: *const c_void,
    exec_query: unsafe extern "system" fn(
        *mut IWbemServices,
        BSTR,
        BSTR,
        i32,
        *mut c_void,
        *mut *mut IEnumWbemClassObject,
    ) -> HRESULT,
    _exec_query_async: *const c_void,
    _exec_notification_query: *const c_void,
    _exec_notification_query_async: *const c_void,
    exec_method: unsafe extern "system" fn(
        *mut IWbemServices,
        BSTR,
        BSTR,
        i32,
        *mut c_void,
        *mut IWbemClassObject,
        *mut *mut IWbemClassObject,
        *mut *mut c_void,
    ) -> HRESULT,
    _exec_method_async: *const c_void,
}

#[repr(C)]
struct IEnumWbemClassObject {
    vtbl: *const IEnumWbemClassObjectVtbl,
}

#[repr(C)]
struct IEnumWbemClassObjectVtbl {
    query_interface: unsafe extern "system" fn(*mut IEnumWbemClassObject, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut IEnumWbemClassObject) -> u32,
    release: unsafe extern "system" fn(*mut IEnumWbemClassObject) -> u32,
    _reset: *const c_void,
    next:
        unsafe extern "system" fn(*mut IEnumWbemClassObject, i32, u32, *mut *mut IWbemClassObject, *mut u32) -> HRESULT,
    _next_async: *const c_void,
    _clone: *const c_void,
    _skip: *const c_void,
}

#[repr(C)]
struct IWbemClassObject {
    vtbl: *const IWbemClassObjectVtbl,
}

#[repr(C)]
struct IWbemClassObjectVtbl {
    query_interface: unsafe extern "system" fn(*mut IWbemClassObject, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut IWbemClassObject) -> u32,
    release: unsafe extern "system" fn(*mut IWbemClassObject) -> u32,
    _get_qualifier_set: *const c_void,
    get: unsafe extern "system" fn(*mut IWbemClassObject, PCWSTR, i32, *mut VARIANT, *mut i32, *mut i32) -> HRESULT,
    _rest: [*const c_void; 22],
}

// Compile-time ABI checks verified against MinGW-w64 `wbemcli.h` and `ntddscsi.h`.
const _: () = {
    const PTR: usize = size_of::<*const c_void>();
    assert!(size_of::<IWbemLocatorVtbl>() == 4 * PTR);
    assert!(offset_of!(IWbemLocatorVtbl, connect_server) == 3 * PTR);
    assert!(size_of::<IWbemServicesVtbl>() == 26 * PTR);
    assert!(offset_of!(IWbemServicesVtbl, exec_query) == 20 * PTR);
    assert!(offset_of!(IWbemServicesVtbl, exec_method) == 24 * PTR);
    assert!(size_of::<IEnumWbemClassObjectVtbl>() == 8 * PTR);
    assert!(offset_of!(IEnumWbemClassObjectVtbl, next) == 4 * PTR);
    assert!(size_of::<IWbemClassObjectVtbl>() == 27 * PTR);
    assert!(offset_of!(IWbemClassObjectVtbl, get) == 4 * PTR);
    #[cfg(target_pointer_width = "64")]
    {
        assert!(size_of::<SCSI_PASS_THROUGH_DIRECT>() == 56);
        assert!(size_of::<ATA_PASS_THROUGH_DIRECT>() == 48);
    }
};

struct OwnedVariant(VARIANT);

impl OwnedVariant {
    fn new() -> Self {
        let mut var = VARIANT::default();
        // SAFETY: `var` is a valid writable `VARIANT` storage slot.
        unsafe {
            VariantInit(&mut var);
        }
        Self(var)
    }

    fn as_mut_ptr(&mut self) -> *mut VARIANT {
        &mut self.0
    }

    fn as_bstr(&self) -> Option<BSTR> {
        // SAFETY: Reading `vt` from an initialized `VARIANT` union (not a `DECIMAL` variant when `vt == VT_BSTR`).
        unsafe {
            if self.0.Anonymous.Anonymous.vt == VT_BSTR {
                let raw = self.0.Anonymous.Anonymous.Anonymous.bstrVal;
                if !raw.is_null() {
                    return Some(raw);
                }
            }
        }
        None
    }

    fn as_u32(&self) -> Option<u32> {
        // WMI COM marshals MOF `uint32` values as `VT_I4` (and occasionally `VT_UI4`/`VT_INT`/`VT_UINT`).
        // SAFETY: Each arm reads only the union member matching `self.0.Anonymous.Anonymous.vt`.
        unsafe {
            let inner = &self.0.Anonymous.Anonymous;
            match inner.vt {
                VT_I4 => Some(inner.Anonymous.lVal as u32),
                VT_UI4 => Some(inner.Anonymous.ulVal),
                VT_INT => Some(inner.Anonymous.intVal as u32),
                VT_UINT => Some(inner.Anonymous.uintVal),
                VT_I2 => Some(inner.Anonymous.iVal as u32),
                VT_UI2 => Some(u32::from(inner.Anonymous.uiVal)),
                VT_UI1 => Some(u32::from(inner.Anonymous.bVal)),
                _ => None,
            }
        }
    }
}

impl Drop for OwnedVariant {
    fn drop(&mut self) {
        // SAFETY: `self.0` was initialized via `VariantInit` and is cleared exactly once.
        unsafe {
            VariantClear(&mut self.0);
        }
    }
}

#[repr(C)]
struct SptdWithSense {
    sptd: SCSI_PASS_THROUGH_DIRECT,
    sense: [u8; 64],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskExtent {
    pub disk_number: u32,
    pub starting_offset: u64,
    pub extent_length: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeCheck {
    /// Canonical volume GUID path with trailing backslash (`\\?\Volume{uuid}\`), for VSS and WMI.
    pub volume_guid: String,
    /// Canonical volume GUID device path without trailing backslash (`\\?\Volume{uuid}`), for `CreateFileW`.
    pub volume_device: String,
    pub extents: Vec<DiskExtent>,
    pub is_dynamic: bool,
}

fn guid_eq(a: GUID, b: GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

fn resolve_canonical_volume_guid(volume: &str) -> anyhow::Result<(String, String)> {
    let mount_root = normalize_volume(volume)?;
    let wide_mount = to_wide(&mount_root);
    let mut out = [0u16; 128];
    // SAFETY: `wide_mount` is NUL-terminated UTF-16 and `out` has capacity `out.len()` code units.
    let ok = unsafe { GetVolumeNameForVolumeMountPointW(wide_mount.as_ptr(), out.as_mut_ptr(), out.len() as u32) };
    if ok == 0 {
        return Err(last_os_error()).with_context(|| format!("GetVolumeNameForVolumeMountPointW({mount_root})"));
    }
    let resolved = from_wide(&out);
    let canon = normalize_volume(&resolved)
        .with_context(|| format!("unexpected canonical volume path {resolved:?} for {mount_root}"))?;
    if !canon.starts_with(r"\\?\Volume{") || !canon.ends_with(r"}\") {
        bail!("resolved volume path {canon:?} is not a canonical \\\\?\\Volume{{uuid}}\\ GUID path");
    }
    let device = canon.trim_end_matches('\\').to_string();
    Ok((canon, device))
}

pub fn resolve_volume_guid(volume: &str) -> anyhow::Result<String> {
    resolve_canonical_volume_guid(volume).map(|(guid, _)| guid)
}

fn query_volume_extents(volume_device: &str) -> anyhow::Result<Vec<DiskExtent>> {
    // `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` uses `FILE_ANY_ACCESS`, so `access = 0` works even on
    // locked volumes where `GENERIC_READ` would be denied before refusal checks complete.
    let handle = open_device(volume_device, 0, FILE_SHARE_ALL, 0)?;
    let header_len = offset_of!(VOLUME_DISK_EXTENTS, Extents);
    let elem_len = size_of::<DISK_EXTENT>();
    let mut cap_extents = 8usize;

    loop {
        let buf_len = header_len + cap_extents * elem_len;
        let mut words = vec![0u64; buf_len.div_ceil(8)];
        // SAFETY: `words` is 8-byte aligned and writable for `buf_len` bytes.
        let res = unsafe {
            device_io_control(
                &handle,
                None,
                IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                null(),
                0,
                words.as_mut_ptr().cast(),
                buf_len as u32,
            )
        };
        let bytes = words.as_ptr().cast::<u8>();
        let returned = match res {
            Ok(n) => n,
            Err((ERROR_MORE_DATA, n)) if (n as usize) >= size_of::<u32>() => {
                // SAFETY: `words` has at least 4 bytes written with `NumberOfDiskExtents`.
                let needed = unsafe { std::ptr::read_unaligned(bytes.cast::<u32>()) } as usize;
                if needed > cap_extents && needed <= 1024 {
                    cap_extents = needed;
                    continue;
                }
                return Err(win32_io_error(ERROR_MORE_DATA))
                    .with_context(|| format!("IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS({volume_device})"));
            }
            Err((err, _)) => {
                return Err(win32_io_error(err))
                    .with_context(|| format!("IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS({volume_device})"));
            }
        };

        if (returned as usize) < header_len {
            bail!("IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS({volume_device}) returned truncated header ({returned} bytes)");
        }
        // SAFETY: `returned >= header_len >= 4`, so `NumberOfDiskExtents` is initialized.
        let count = unsafe { std::ptr::read_unaligned(bytes.cast::<u32>()) } as usize;
        let max_fit = (returned as usize - header_len) / elem_len;
        let n = count.min(max_fit);
        if n == 0 {
            bail!("volume {volume_device} reported zero physical disk extents");
        }
        let mut extents = Vec::with_capacity(n);
        for i in 0..n {
            // SAFETY: `header_len + (i + 1) * elem_len <= returned <= buf_len`.
            let ext = unsafe { std::ptr::read_unaligned(bytes.add(header_len + i * elem_len).cast::<DISK_EXTENT>()) };
            if ext.StartingOffset < 0 || ext.ExtentLength < 0 {
                bail!("volume {volume_device} reported negative disk extent geometry on disk {}", ext.DiskNumber);
            }
            extents.push(DiskExtent {
                disk_number: ext.DiskNumber,
                starting_offset: ext.StartingOffset as u64,
                extent_length: ext.ExtentLength as u64,
            });
        }
        return Ok(extents);
    }
}

fn query_storage_device_bus(disk_handle: &OwnedHandle, disk_number: u32) -> anyhow::Result<(STORAGE_BUS_TYPE, bool)> {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut buf = vec![0u8; 1024];
    // SAFETY: `query` is initialized and `buf` is writable for `buf.len()` bytes.
    let returned = unsafe {
        device_io_control(
            disk_handle,
            None,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&raw const query).cast(),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
        )
    }
    .map_err(|(err, _)| {
        anyhow::Error::new(win32_io_error(err))
            .context(format!("IOCTL_STORAGE_QUERY_PROPERTY(StorageDeviceProperty, PhysicalDrive{disk_number})"))
    })?;
    let min_len = offset_of!(STORAGE_DEVICE_DESCRIPTOR, BusType) + size_of::<STORAGE_BUS_TYPE>();
    if (returned as usize) < min_len {
        bail!("PhysicalDrive{disk_number}: truncated STORAGE_DEVICE_DESCRIPTOR ({returned} bytes)");
    }
    // Read raw byte rather than transmuting to Rust `bool` in case a driver sets non-0/1 bits.
    let removable = buf[offset_of!(STORAGE_DEVICE_DESCRIPTOR, RemovableMedia)] != 0;
    let bus_off = offset_of!(STORAGE_DEVICE_DESCRIPTOR, BusType);
    let bus_type = i32::from_ne_bytes(buf[bus_off..bus_off + 4].try_into().expect("4 bytes"));
    Ok((bus_type, removable))
}

#[allow(non_upper_case_globals)]
fn check_bus_type(disk_number: u32, bus_type: STORAGE_BUS_TYPE, removable_media: bool) -> anyhow::Result<()> {
    match bus_type {
        BusTypeUsb => bail!("refusing PhysicalDrive{disk_number}: backed by removable USB bus (BusTypeUsb)"),
        BusTypeSd => bail!("refusing PhysicalDrive{disk_number}: backed by removable SD card bus (BusTypeSd)"),
        BusTypeMmc if removable_media => {
            bail!("refusing PhysicalDrive{disk_number}: backed by removable MMC media (BusTypeMmc, RemovableMedia=1)")
        }
        BusType1394 => bail!("refusing PhysicalDrive{disk_number}: backed by removable IEEE 1394 bus"),
        BusTypeAtapi => bail!("refusing PhysicalDrive{disk_number}: backed by ATAPI optical/removable bus"),
        BusTypeNvme
        | BusTypeSata
        | BusTypeScsi
        | BusTypeSas
        | BusTypeAta
        | BusTypeRAID
        | BusTypeiScsi
        | BusTypeVirtual
        | BusTypeFileBackedVirtual
        | BusTypeSpaces
        | BusTypeSCM
        | BusTypeMmc
        | BusTypeFibre
        | BusTypeUfs => Ok(()),
        other if removable_media => {
            bail!("refusing PhysicalDrive{disk_number}: unrecognized removable storage bus type {other}")
        }
        other => {
            log::warn!("PhysicalDrive{disk_number}: permitting non-removable unrecognized bus type {other}");
            Ok(())
        }
    }
}

fn query_adapter_alignment(disk_handle: &OwnedHandle) -> usize {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageAdapterProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut desc = STORAGE_ADAPTER_DESCRIPTOR::default();
    // SAFETY: `query` is initialized and `desc` is valid writable storage for its size.
    let res = unsafe {
        device_io_control(
            disk_handle,
            None,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&raw const query).cast(),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            (&raw mut desc).cast(),
            size_of::<STORAGE_ADAPTER_DESCRIPTOR>() as u32,
        )
    };
    const MAX_ADAPTER_ALIGNMENT: usize = 65_536;
    let min_len = offset_of!(STORAGE_ADAPTER_DESCRIPTOR, AlignmentMask) + size_of::<u32>();
    match res {
        Ok(returned) if (returned as usize) >= min_len => {
            (desc.AlignmentMask as usize).saturating_add(1).clamp(4096, MAX_ADAPTER_ALIGNMENT)
        }
        _ => 4096,
    }
}

fn detect_dynamic_disk(disk_handle: &OwnedHandle, disk_number: u32) -> anyhow::Result<bool> {
    let header_len = offset_of!(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry);
    let elem_len = size_of::<PARTITION_INFORMATION_EX>();
    let mut cap_parts = 16usize;

    loop {
        let buf_len = header_len + cap_parts * elem_len;
        let mut words = vec![0u64; buf_len.div_ceil(8)];
        // SAFETY: `words` is 8-byte aligned and writable for `buf_len` bytes.
        let returned = match unsafe {
            device_io_control(
                disk_handle,
                None,
                IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
                null(),
                0,
                words.as_mut_ptr().cast(),
                buf_len as u32,
            )
        } {
            Ok(n) => n,
            Err((ERROR_INSUFFICIENT_BUFFER | ERROR_MORE_DATA, _)) if cap_parts < 512 => {
                cap_parts *= 2;
                continue;
            }
            Err((err, _)) => {
                return Err(win32_io_error(err))
                    .with_context(|| format!("IOCTL_DISK_GET_DRIVE_LAYOUT_EX(PhysicalDrive{disk_number})"));
            }
        };

        if (returned as usize) < header_len {
            bail!("IOCTL_DISK_GET_DRIVE_LAYOUT_EX(PhysicalDrive{disk_number}) returned truncated buffer");
        }
        let base = words.as_ptr().cast::<u8>();
        // SAFETY: `returned >= header_len >= 8`, covering `PartitionStyle` and `PartitionCount`.
        let style = unsafe { std::ptr::read_unaligned(base.cast::<u32>()) } as i32;
        // SAFETY: Offset 4 holds `PartitionCount: u32`.
        let count = unsafe { std::ptr::read_unaligned(base.add(4).cast::<u32>()) } as usize;
        let max_fit = (returned as usize - header_len) / elem_len;
        let n = count.min(max_fit);

        let union_off = offset_of!(PARTITION_INFORMATION_EX, Anonymous);
        let mbr_type_off = union_off
            + offset_of!(PARTITION_INFORMATION_EX_0, Mbr)
            + offset_of!(PARTITION_INFORMATION_MBR, PartitionType);
        let gpt_type_off = union_off
            + offset_of!(PARTITION_INFORMATION_EX_0, Gpt)
            + offset_of!(PARTITION_INFORMATION_GPT, PartitionType);

        for i in 0..n {
            // SAFETY: `header_len + (i + 1) * elem_len <= returned <= buf_len`.
            let entry = unsafe { base.add(header_len + i * elem_len) };
            match style {
                PARTITION_STYLE_MBR => {
                    // SAFETY: `mbr_type_off < elem_len`, reading a single `u8` avoids touching `bool` fields.
                    let part_type = unsafe { *entry.add(mbr_type_off) };
                    if part_type == PARTITION_LDM as u8 {
                        return Ok(true);
                    }
                }
                PARTITION_STYLE_GPT => {
                    // SAFETY: `gpt_type_off + size_of::<GUID>() <= elem_len`.
                    let part_guid = unsafe { std::ptr::read_unaligned(entry.add(gpt_type_off).cast::<GUID>()) };
                    if guid_eq(part_guid, PARTITION_LDM_METADATA_GUID) || guid_eq(part_guid, PARTITION_LDM_DATA_GUID) {
                        return Ok(true);
                    }
                }
                _ => {}
            }
        }
        return Ok(false);
    }
}

/// # Safety
///
/// `proxy` must be a valid non-null COM `IUnknown`-derived proxy pointer.
unsafe fn set_wmi_proxy_blanket(proxy: *mut c_void, label: &str) -> anyhow::Result<()> {
    // SAFETY: Caller guarantees `proxy` is a valid WMI COM proxy; pkt-privacy impersonation is required by WMI.
    let hr = unsafe {
        CoSetProxyBlanket(
            proxy,
            RPC_C_AUTHN_WINNT,
            RPC_C_AUTHZ_NONE,
            null(),
            RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            null(),
            EOAC_NONE as u32,
        )
    };
    if hr < 0 {
        bail!("CoSetProxyBlanket({label}) failed: {}", format_hresult(hr));
    }
    Ok(())
}

fn check_bitlocker_wmi(volume_guid: &str) -> anyhow::Result<bool> {
    let _com = ComGuard::init()?;

    let mut raw_locator: *mut c_void = null_mut();
    // SAFETY: COM is initialized on this thread; `WbemLocator` and `IID_IWBEM_LOCATOR` are valid GUIDs.
    let hr = unsafe {
        CoCreateInstance(&WbemLocator, null_mut(), CLSCTX_INPROC_SERVER, &IID_IWBEM_LOCATOR, &mut raw_locator)
    };
    if hr < 0 {
        bail!("CoCreateInstance(CLSID_WbemLocator) failed: {}", format_hresult(hr));
    }
    // SAFETY: `CoCreateInstance` succeeded and transferred one `IWbemLocator` reference.
    let locator = unsafe { ComPtr::from_raw(raw_locator.cast::<IWbemLocator>()) }
        .context("CoCreateInstance(CLSID_WbemLocator) returned null")?;

    let ns = BStr::new(r"ROOT\CIMV2\Security\MicrosoftVolumeEncryption")?;
    let mut raw_services: *mut IWbemServices = null_mut();
    // SAFETY: `locator` is a valid `IWbemLocator` pointer and `ns` is a valid `BSTR`.
    let hr = unsafe {
        let vtbl = (*locator.as_raw()).vtbl;
        ((*vtbl).connect_server)(
            locator.as_raw(),
            ns.as_raw(),
            null(),
            null(),
            null(),
            0,
            null(),
            null_mut(),
            &mut raw_services,
        )
    };
    if hr == WBEM_E_INVALID_NAMESPACE {
        log::info!(
            "WMI namespace ROOT\\CIMV2\\Security\\MicrosoftVolumeEncryption unavailable (WBEM_E_INVALID_NAMESPACE); falling through to raw boot-sector check"
        );
        return Ok(false);
    }
    if hr < 0 {
        bail!("IWbemLocator::ConnectServer(MicrosoftVolumeEncryption) failed: {}", format_hresult(hr));
    }
    // SAFETY: `ConnectServer` succeeded and transferred one `IWbemServices` reference.
    let services = unsafe { ComPtr::from_raw(raw_services) }.context("ConnectServer returned null IWbemServices")?;
    // SAFETY: `services` is a valid `IWbemServices` COM proxy.
    unsafe { set_wmi_proxy_blanket(services.as_raw().cast(), "IWbemServices") }?;

    // `volume_guid` is strictly validated as `\\?\Volume{36-hex-uuid}\` before formatting WQL.
    let wql_escaped = volume_guid.replace('\\', r"\\");
    let wql = BStr::new(&format!("SELECT * FROM Win32_EncryptableVolume WHERE DeviceID = '{wql_escaped}'"))?;
    let lang = BStr::new("WQL")?;
    let mut raw_enum: *mut IEnumWbemClassObject = null_mut();
    // SAFETY: `services` is valid with proxy blanket set; `lang` and `wql` are valid `BSTR`s.
    let hr = unsafe {
        let vtbl = (*services.as_raw()).vtbl;
        ((*vtbl).exec_query)(
            services.as_raw(),
            lang.as_raw(),
            wql.as_raw(),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            null_mut(),
            &mut raw_enum,
        )
    };
    if hr < 0 {
        bail!("WMI ExecQuery(Win32_EncryptableVolume) failed: {}", format_hresult(hr));
    }
    // SAFETY: `ExecQuery` succeeded and transferred one `IEnumWbemClassObject` reference.
    let enumerator = unsafe { ComPtr::from_raw(raw_enum) }.context("ExecQuery returned null enumerator")?;
    // SAFETY: `enumerator` is a separate WMI COM proxy requiring its own security blanket before `Next`.
    unsafe { set_wmi_proxy_blanket(enumerator.as_raw().cast(), "IEnumWbemClassObject") }?;

    let m_conversion = BStr::new("GetConversionStatus")?;
    let m_protection = BStr::new("GetProtectionStatus")?;
    let mut matched_any_row = false;

    loop {
        let mut raw_obj: *mut IWbemClassObject = null_mut();
        let mut returned = 0u32;
        // SAFETY: `enumerator` is a valid `IEnumWbemClassObject` pointer.
        let hr = unsafe {
            let vtbl = (*enumerator.as_raw()).vtbl;
            ((*vtbl).next)(enumerator.as_raw(), WBEM_INFINITE, 1, &mut raw_obj, &mut returned)
        };
        if hr == WBEM_S_FALSE || returned == 0 {
            break;
        }
        if hr < 0 {
            bail!("IEnumWbemClassObject::Next failed: {}", format_hresult(hr));
        }
        // SAFETY: `Next` returned `returned == 1` and transferred one `IWbemClassObject` reference.
        let obj = unsafe { ComPtr::from_raw(raw_obj) }.context("WMI enumerator returned null object")?;

        // SAFETY: `w!("__PATH")` is a static NUL-terminated UTF-16 literal.
        let path_var = unsafe { wmi_get(&obj, w!("__PATH"), "__PATH") }?;
        let obj_path = path_var.as_bstr().context("Win32_EncryptableVolume.__PATH is not a non-null BSTR")?;

        // SAFETY: `obj_path` points into live `path_var` and `w!("ConversionStatus")` is static UTF-16.
        let conv = unsafe {
            exec_wmi_u32_method(
                &services,
                obj_path,
                &m_conversion,
                "GetConversionStatus",
                w!("ConversionStatus"),
                volume_guid,
            )
        }?;
        if conv != 0 {
            bail!(
                "refusing volume {volume_guid}: BitLocker encryption active or pending (ConversionStatus={conv}; includes Win11 clear-key Auto-DE)"
            );
        }

        // SAFETY: `obj_path` points into live `path_var` and `w!("ProtectionStatus")` is static UTF-16.
        let prot = unsafe {
            exec_wmi_u32_method(
                &services,
                obj_path,
                &m_protection,
                "GetProtectionStatus",
                w!("ProtectionStatus"),
                volume_guid,
            )
        }?;
        if prot != 0 {
            bail!("refusing volume {volume_guid}: BitLocker protection is enabled or locked (ProtectionStatus={prot})");
        }
        matched_any_row = true;
    }

    if !matched_any_row {
        log::warn!(
            "WMI Win32_EncryptableVolume returned 0 rows for {volume_guid}; requiring raw boot-sector verification"
        );
    }
    Ok(matched_any_row)
}

/// # Safety
///
/// `prop` must point to a valid NUL-terminated UTF-16 WMI property name.
unsafe fn wmi_get(obj: &ComPtr<IWbemClassObject>, prop: PCWSTR, label: &str) -> anyhow::Result<OwnedVariant> {
    let mut var = OwnedVariant::new();
    // SAFETY: `obj` is valid, caller guarantees `prop` is NUL-terminated UTF-16, and `var` is initialized.
    let hr = unsafe {
        let vtbl = (*obj.as_raw()).vtbl;
        ((*vtbl).get)(obj.as_raw(), prop, 0, var.as_mut_ptr(), null_mut(), null_mut())
    };
    if hr < 0 {
        bail!("IWbemClassObject::Get({label}) failed: {}", format_hresult(hr));
    }
    Ok(var)
}

/// # Safety
///
/// `obj_path` must be a valid non-null `BSTR` WMI object path, and `out_prop` must point to a
/// valid NUL-terminated UTF-16 WMI output property name.
unsafe fn exec_wmi_u32_method(
    services: &ComPtr<IWbemServices>,
    obj_path: BSTR,
    method: &BStr,
    method_label: &str,
    out_prop: PCWSTR,
    volume_guid: &str,
) -> anyhow::Result<u32> {
    let mut raw_out: *mut IWbemClassObject = null_mut();
    // SAFETY: `services` and `method` are valid COM/BSTR wrappers; caller guarantees `obj_path` is a
    // valid `BSTR`; `pInParams = null` is valid for `Win32_EncryptableVolume::GetConversionStatus`
    // and `GetProtectionStatus`.
    let hr = unsafe {
        let vtbl = (*services.as_raw()).vtbl;
        ((*vtbl).exec_method)(
            services.as_raw(),
            obj_path,
            method.as_raw(),
            0,
            null_mut(),
            null_mut(),
            &mut raw_out,
            null_mut(),
        )
    };
    if hr == FVE_E_LOCKED_VOLUME {
        bail!("refusing volume {volume_guid}: BitLocker volume is locked (FVE_E_LOCKED_VOLUME)");
    }
    if hr < 0 {
        bail!("WMI ExecMethod({method_label}) failed: {}", format_hresult(hr));
    }
    // SAFETY: `ExecMethod` succeeded and transferred one `IWbemClassObject` reference in `raw_out`.
    let out_obj = unsafe { ComPtr::from_raw(raw_out) }
        .with_context(|| format!("WMI ExecMethod({method_label}) returned null output parameters"))?;

    // SAFETY: `w!("ReturnValue")` is a static NUL-terminated UTF-16 literal.
    let ret_var = unsafe { wmi_get(&out_obj, w!("ReturnValue"), &format!("{method_label}.ReturnValue")) }?;
    let ret_val =
        ret_var.as_u32().with_context(|| format!("WMI {method_label} ReturnValue has unexpected VARIANT type"))?;
    if ret_val == FVE_E_LOCKED_VOLUME as u32 {
        bail!("refusing volume {volume_guid}: BitLocker volume is locked (FVE_E_LOCKED_VOLUME)");
    }
    if ret_val != 0 {
        bail!("WMI {method_label} failed with ReturnValue 0x{ret_val:08X}");
    }

    // SAFETY: Caller guarantees `out_prop` is a valid NUL-terminated UTF-16 WMI property name.
    let val_var = unsafe { wmi_get(&out_obj, out_prop, method_label) }?;
    val_var.as_u32().with_context(|| format!("WMI {method_label} output property has unexpected VARIANT type"))
}

fn check_bitlocker_raw_boot_sector(volume_guid: &str, extent: DiskExtent) -> anyhow::Result<()> {
    let drive_path = format!(r"\\.\PhysicalDrive{}", extent.disk_number);
    let handle = open_device(&drive_path, GENERIC_READ, FILE_SHARE_ALL, FILE_FLAG_NO_BUFFERING)?;

    // Align down to 4 KiB for `FILE_FLAG_NO_BUFFERING` on both 512e and 4Kn disks.
    let aligned_off = extent.starting_offset & !4095u64;
    let delta = (extent.starting_offset - aligned_off) as usize;
    let read_len = if delta == 0 { 4096usize } else { 8192usize };

    let seek_pos = i64::try_from(aligned_off).context("partition offset overflows i64")?;
    // SAFETY: `handle` is a valid synchronous disk handle.
    let ok = unsafe { SetFilePointerEx(handle.as_raw(), seek_pos, null_mut(), FILE_BEGIN) };
    if ok == 0 {
        return Err(last_os_error()).with_context(|| format!("SetFilePointerEx({drive_path}, {aligned_off})"));
    }

    let mut buf = PageAlignedBuf::new(read_len).context("allocating aligned boot-sector buffer")?;
    let mut read_bytes = 0u32;
    // SAFETY: `buf` is 64 KiB-aligned (`VirtualAlloc`) and `read_len` is a 4 KiB multiple.
    let ok = unsafe { ReadFile(handle.as_raw(), buf.as_mut_ptr(), read_len as u32, &mut read_bytes, null_mut()) };
    if ok == 0 {
        return Err(last_os_error()).with_context(|| format!("ReadFile({drive_path} @ {aligned_off})"));
    }
    if (read_bytes as usize) < delta + 11 {
        bail!("{drive_path}: short boot-sector read ({read_bytes} bytes at offset {aligned_off})");
    }
    if &buf.as_slice()[delta + 3..delta + 11] == FVE_SIGNATURE {
        bail!(
            "refusing volume {volume_guid}: raw partition boot sector on {drive_path} carries BitLocker '-FVE-FS-' signature"
        );
    }
    Ok(())
}

enum PassthroughOutcome {
    Data(usize),
    Unsupported,
}

fn send_ata_trusted_receive(
    handle: &OwnedHandle,
    dma_buf: &mut PageAlignedBuf,
    use_dma: bool,
) -> anyhow::Result<PassthroughOutcome> {
    dma_buf.as_mut_slice().fill(0);
    let mut aptd = ATA_PASS_THROUGH_DIRECT {
        Length: size_of::<ATA_PASS_THROUGH_DIRECT>() as u16,
        AtaFlags: if use_dma { (ATA_FLAGS_DATA_IN | ATA_FLAGS_USE_DMA) as u16 } else { ATA_FLAGS_DATA_IN as u16 },
        DataTransferLength: OPAL_DISCOVERY_BYTES as u32,
        TimeOutValue: 10,
        DataBuffer: dma_buf.as_mut_ptr().cast(),
        ..Default::default()
    };
    // ACS-4 TRUSTED RECEIVE: Features=0x01 (TCG), SectorCount=4 (2048 B), LbaMid=0x01, LbaHigh=0x00.
    aptd.CurrentTaskFile[0] = TCG_SECURITY_PROTOCOL;
    aptd.CurrentTaskFile[1] = (OPAL_DISCOVERY_BYTES / 512) as u8;
    aptd.CurrentTaskFile[3] = 0x01;
    aptd.CurrentTaskFile[4] = 0x00;
    aptd.CurrentTaskFile[6] = if use_dma { ATA_CMD_TRUSTED_RECEIVE_DMA } else { ATA_CMD_TRUSTED_RECEIVE_PIO };

    // SAFETY: `aptd` has valid size and points to `dma_buf` aligned for the adapter and sized for 2048 bytes.
    if let Err((err, _)) = unsafe {
        device_io_control(
            handle,
            None,
            IOCTL_ATA_PASS_THROUGH_DIRECT,
            (&raw const aptd).cast(),
            size_of::<ATA_PASS_THROUGH_DIRECT>() as u32,
            (&raw mut aptd).cast(),
            size_of::<ATA_PASS_THROUGH_DIRECT>() as u32,
        )
    } {
        if matches!(err, ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_IO_DEVICE) {
            return Ok(PassthroughOutcome::Unsupported);
        }
        return Err(win32_io_error(err)).context("IOCTL_ATA_PASS_THROUGH_DIRECT(TRUSTED RECEIVE)");
    }

    let status = aptd.CurrentTaskFile[6];
    let err_reg = aptd.CurrentTaskFile[0];
    if (status & ATA_STATUS_ERR) != 0 {
        if (err_reg & ATA_ERROR_ABRT) != 0 {
            return Ok(PassthroughOutcome::Unsupported);
        }
        bail!("ATA TRUSTED RECEIVE failed (status=0x{status:02X}, error=0x{err_reg:02X})");
    }
    Ok(PassthroughOutcome::Data((aptd.DataTransferLength as usize).min(OPAL_DISCOVERY_BYTES)))
}

fn scsi_sense_key(sense: &[u8]) -> Option<u8> {
    if sense.len() < 3 {
        return None;
    }
    match sense[0] & 0x7F {
        // Fixed-format sense data (SPC-4).
        0x70 | 0x71 => Some(sense[2] & 0x0F),
        // Descriptor-format sense data (SPC-4).
        0x72 | 0x73 => Some(sense[1] & 0x0F),
        _ => None,
    }
}

fn send_scsi_security_protocol_in(
    handle: &OwnedHandle,
    dma_buf: &mut PageAlignedBuf,
) -> anyhow::Result<PassthroughOutcome> {
    dma_buf.as_mut_slice().fill(0);
    let mut req = SptdWithSense {
        sptd: SCSI_PASS_THROUGH_DIRECT {
            Length: size_of::<SCSI_PASS_THROUGH_DIRECT>() as u16,
            CdbLength: 12,
            SenseInfoLength: 64,
            DataIn: SCSI_IOCTL_DATA_IN as u8,
            DataTransferLength: OPAL_DISCOVERY_BYTES as u32,
            TimeOutValue: 10,
            DataBuffer: dma_buf.as_mut_ptr().cast(),
            SenseInfoOffset: offset_of!(SptdWithSense, sense) as u32,
            ..Default::default()
        },
        sense: [0u8; 64],
    };
    // SPC-4 SECURITY PROTOCOL IN (0xA2), protocol 0x01 (TCG), ComID 0x0001, INC_512=0, len=2048 BE.
    req.sptd.Cdb[0] = SCSI_OP_SECURITY_PROTOCOL_IN;
    req.sptd.Cdb[1] = TCG_SECURITY_PROTOCOL;
    req.sptd.Cdb[2] = 0x00;
    req.sptd.Cdb[3] = 0x01;
    let alloc_be = (OPAL_DISCOVERY_BYTES as u32).to_be_bytes();
    req.sptd.Cdb[6..10].copy_from_slice(&alloc_be);

    // SAFETY: `req` contains `SCSI_PASS_THROUGH_DIRECT` followed by its 64-byte sense buffer at `SenseInfoOffset`,
    // and `DataBuffer` points to `dma_buf` aligned to the adapter's `AlignmentMask` (>= 4 KiB).
    if let Err((err, _)) = unsafe {
        device_io_control(
            handle,
            None,
            IOCTL_SCSI_PASS_THROUGH_DIRECT,
            (&raw const req).cast(),
            size_of::<SptdWithSense>() as u32,
            (&raw mut req).cast(),
            size_of::<SptdWithSense>() as u32,
        )
    } {
        if matches!(err, ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_IO_DEVICE) {
            return Ok(PassthroughOutcome::Unsupported);
        }
        return Err(win32_io_error(err)).context("IOCTL_SCSI_PASS_THROUGH_DIRECT(SECURITY PROTOCOL IN)");
    }

    match req.sptd.ScsiStatus {
        SCSI_STATUS_GOOD => {
            Ok(PassthroughOutcome::Data((req.sptd.DataTransferLength as usize).min(OPAL_DISCOVERY_BYTES)))
        }
        SCSI_STATUS_CHECK_CONDITION => {
            let sk = scsi_sense_key(&req.sense);
            if sk == Some(SCSI_SENSE_ILLEGAL_REQUEST) {
                return Ok(PassthroughOutcome::Unsupported);
            }
            bail!(
                "SCSI SECURITY PROTOCOL IN returned CHECK CONDITION (sense_key={sk:?}, sense[0..4]={:02X?})",
                &req.sense[..4]
            );
        }
        other => bail!("SCSI SECURITY PROTOCOL IN returned unexpected SCSI status 0x{other:02X}"),
    }
}

#[allow(non_upper_case_globals)]
fn check_tcg_opal(disk_number: u32, bus_type: STORAGE_BUS_TYPE, alignment: usize) -> anyhow::Result<()> {
    // Virtual / Storage Spaces disks cannot be hardware TCG Opal SEDs; skip raw passthrough.
    if matches!(bus_type, BusTypeVirtual | BusTypeFileBackedVirtual | BusTypeSpaces) {
        return Ok(());
    }

    let drive_path = format!(r"\\.\PhysicalDrive{disk_number}");
    // `IOCTL_{ATA,SCSI}_PASS_THROUGH_DIRECT` require `FILE_READ_ACCESS | FILE_WRITE_ACCESS` in `ntddscsi.h`.
    let handle = open_device(&drive_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_ALL, 0)?;
    let mut dma_buf = PageAlignedBuf::new_aligned(OPAL_DISCOVERY_BYTES, alignment)
        .with_context(|| format!("allocating TCG discovery DMA buffer for {drive_path}"))?;

    let outcome = if matches!(bus_type, BusTypeSata | BusTypeAta) {
        match send_ata_trusted_receive(&handle, &mut dma_buf, false)? {
            PassthroughOutcome::Data(n) => PassthroughOutcome::Data(n),
            PassthroughOutcome::Unsupported => match send_ata_trusted_receive(&handle, &mut dma_buf, true)? {
                PassthroughOutcome::Data(n) => PassthroughOutcome::Data(n),
                PassthroughOutcome::Unsupported => send_scsi_security_protocol_in(&handle, &mut dma_buf)?,
            },
        }
    } else {
        send_scsi_security_protocol_in(&handle, &mut dma_buf)?
    };

    let PassthroughOutcome::Data(n) = outcome else {
        return Ok(());
    };
    if n == 0 {
        return Ok(());
    }
    let state = parse_level0_discovery(&dma_buf.as_slice()[..n])
        .with_context(|| format!("{drive_path}: parsing TCG Level 0 Discovery response"))?;
    if let Some(locking) = state
        && locking.should_refuse()
    {
        bail!(
            "refusing {drive_path}: TCG Opal hardware locking is active (enabled={}, locked={})",
            locking.enabled,
            locking.locked
        );
    }
    Ok(())
}

pub fn check_volume(volume: &str) -> anyhow::Result<VolumeCheck> {
    let (volume_guid, volume_device) = resolve_canonical_volume_guid(volume)?;
    let extents = query_volume_extents(&volume_device)?;

    let unique_disks: BTreeSet<u32> = extents.iter().map(|e| e.disk_number).collect();
    let mut disk_info: Vec<(u32, STORAGE_BUS_TYPE, usize)> = Vec::with_capacity(unique_disks.len());
    let mut is_dynamic = false;

    for &disk_number in &unique_disks {
        let drive_path = format!(r"\\.\PhysicalDrive{disk_number}");
        let ro_handle = open_device(&drive_path, 0, FILE_SHARE_ALL, 0)?;
        let (bus_type, removable) = query_storage_device_bus(&ro_handle, disk_number)?;
        check_bus_type(disk_number, bus_type, removable)?;
        let alignment = query_adapter_alignment(&ro_handle);
        if detect_dynamic_disk(&ro_handle, disk_number)? {
            is_dynamic = true;
        }
        disk_info.push((disk_number, bus_type, alignment));
    }

    // Layer 1 (WMI COM) + Layer 2 (raw boot sector below `fvevol` for single-extent basic volumes).
    // Fail closed if WMI could not verify a dynamic or multi-extent volume.
    let wmi_checked = check_bitlocker_wmi(&volume_guid)?;
    if !is_dynamic && extents.len() == 1 {
        check_bitlocker_raw_boot_sector(&volume_guid, extents[0])?;
    } else if !wmi_checked {
        bail!(
            "refusing volume {volume_guid}: BitLocker WMI could not verify this {} volume and raw boot-sector fallback is only valid for single-extent basic volumes",
            if is_dynamic { "dynamic (LDM)" } else { "multi-extent" }
        );
    }

    for (disk_number, bus_type, alignment) in disk_info {
        check_tcg_opal(disk_number, bus_type, alignment)?;
    }

    Ok(VolumeCheck { volume_guid, volume_device, extents, is_dynamic })
}

pub fn check_disk(disk_number: u32, is_system_disk: bool, probed: &ProbedDisk) -> anyhow::Result<()> {
    let drive_path = format!(r"\\.\PhysicalDrive{disk_number}");
    let ro_handle = open_device(&drive_path, 0, FILE_SHARE_ALL, 0)?;
    let (bus_type, removable) = query_storage_device_bus(&ro_handle, disk_number)?;
    check_bus_type(disk_number, bus_type, removable)?;
    let alignment = query_adapter_alignment(&ro_handle);

    let is_dynamic = probed.info.is_dynamic || detect_dynamic_disk(&ro_handle, disk_number)?;
    if is_dynamic && !is_system_disk {
        bail!(
            "refusing {drive_path}: Windows Dynamic Disks (LDM) cannot be backed up as Disk sources \
             unless they are the system disk; add individual volumes with 'strata add <name> --volume <drive>' instead"
        );
    }

    let mut checked_wmi_guids = BTreeSet::new();
    let mut esp_offsets = BTreeSet::new();
    for part in &probed.layout.partitions {
        if part.role == PartitionRole::Esp {
            esp_offsets.insert(part.start_offset);
        }
    }

    for vol in &probed.volumes {
        let canon = normalize_volume(&vol.volume_guid).unwrap_or_else(|_| vol.volume_guid.to_ascii_lowercase());
        if checked_wmi_guids.insert(canon.clone()) {
            let wmi_checked = check_bitlocker_wmi(&canon)?;
            if (is_dynamic || vol.multi_extent) && !wmi_checked {
                bail!(
                    "refusing {drive_path}: BitLocker WMI could not verify {} volume {canon} and raw boot-sector fallback is only valid for single-extent basic volumes",
                    if is_dynamic { "dynamic (LDM)" } else { "multi-extent" }
                );
            }
        }
    }

    let mut checked_raw_offsets = BTreeSet::new();
    for part in &probed.layout.partitions {
        if matches!(part.role, PartitionRole::Msr | PartitionRole::Esp) {
            continue;
        }
        // On a dynamic system disk, the synthesized `WindowsOs` partition offset is a 1 MiB-aligned
        // target-layout placement rather than the live LDM physical extent; raw checks run against
        // `probed.volumes` below.
        if is_dynamic && part.role == PartitionRole::WindowsOs {
            continue;
        }
        if checked_raw_offsets.insert(part.start_offset) {
            let label = part.backup_volume_guid.as_deref().unwrap_or(&part.part_name);
            check_bitlocker_raw_boot_sector(
                label,
                DiskExtent { disk_number, starting_offset: part.start_offset, extent_length: part.length_bytes },
            )?;
        }
    }
    if is_dynamic {
        for vol in &probed.volumes {
            if vol.multi_extent || esp_offsets.contains(&vol.starting_offset) {
                continue;
            }
            if checked_raw_offsets.insert(vol.starting_offset) {
                check_bitlocker_raw_boot_sector(
                    &vol.volume_guid,
                    DiskExtent {
                        disk_number: vol.disk_number,
                        starting_offset: vol.starting_offset,
                        extent_length: vol.extent_length,
                    },
                )?;
            }
        }
    }

    check_tcg_opal(disk_number, bus_type, alignment)?;
    Ok(())
}
