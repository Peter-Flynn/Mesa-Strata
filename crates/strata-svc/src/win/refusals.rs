//! Zero-subprocess volume and whole-disk admission refusals (`check_volume`, `check_disk`):
//! BitLocker (WMI COM + raw `-FVE-FS-`), removable bus types (`BusTypeUsb`, `BusTypeSd`,
//! removable `BusTypeMmc`, `BusType1394`, `BusTypeAtapi`), TCG Opal hardware locking
//! (NVMe/SCSI `0xA2` and SATA `0x5C`/`0x5D`), and non-system dynamic-disk (LDM) rejection.

use std::collections::BTreeSet;
use std::ffi::c_void;
use std::mem::{MaybeUninit, offset_of, size_of};
use std::ptr::{null, null_mut};

use anyhow::{Context, bail};
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_FUNCTION, ERROR_IO_DEVICE, ERROR_NOT_SUPPORTED, FVE_E_LOCKED_VOLUME, GENERIC_READ, GENERIC_WRITE,
};
use windows_sys::Win32::Storage::FileSystem::{
    BusType1394, BusTypeAta, BusTypeAtapi, BusTypeFibre, BusTypeFileBackedVirtual, BusTypeMmc, BusTypeNvme,
    BusTypeRAID, BusTypeSCM, BusTypeSas, BusTypeSata, BusTypeScsi, BusTypeSd, BusTypeSpaces, BusTypeUfs, BusTypeUsb,
    BusTypeVirtual, BusTypeiScsi, FILE_FLAG_NO_BUFFERING, STORAGE_BUS_TYPE,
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
    IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery, STORAGE_ADAPTER_DESCRIPTOR, STORAGE_PROPERTY_QUERY,
    StorageAdapterProperty,
};
use windows_sys::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE};
use windows_sys::Win32::System::Variant::{
    VARIANT, VT_BSTR, VT_I2, VT_I4, VT_INT, VT_UI1, VT_UI2, VT_UI4, VT_UINT, VariantClear, VariantInit,
};
use windows_sys::Win32::System::Wmi::{
    WBEM_E_INVALID_NAMESPACE, WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_S_FALSE, WBEM_S_TIMEDOUT,
    WbemLocator,
};
use windows_sys::core::{BSTR, GUID, HRESULT, PCWSTR, w};

use strata_disk::PartitionRole;
use strata_disk::win::ProbedDisk;
pub use strata_disk::win::probe::DiskExtent;
use strata_disk::win::probe::{is_dynamic_disk, query_storage_bus, query_volume_extents, volume_guid_for_mount_point};
use strata_disk::win::raw_io::read_aligned;

use crate::config::normalize_volume;
use crate::opal_parse::parse_level0_discovery;
use crate::win::{
    BStr, ComGuard, ComPtr, FILE_SHARE_ALL, OwnedHandle, PageAlignedBuf, device_io_control, format_hresult,
    open_device, win32_io_error,
};

const FVE_SIGNATURE: &[u8; 8] = b"-FVE-FS-";
const OPAL_DISCOVERY_BYTES: usize = 2048;
const SCSI_STATUS_GOOD: u8 = 0x00;
const SCSI_STATUS_CHECK_CONDITION: u8 = 0x02;
const SCSI_SENSE_ILLEGAL_REQUEST: u8 = 0x05;
const SCSI_SENSE_UNIT_ATTENTION: u8 = 0x06;
const ATA_STATUS_ERR: u8 = 0x01;
const ATA_ERROR_ABRT: u8 = 0x04;
const ATA_CMD_TRUSTED_RECEIVE_PIO: u8 = 0x5C;
const ATA_CMD_TRUSTED_RECEIVE_DMA: u8 = 0x5D;
const SCSI_OP_SECURITY_PROTOCOL_IN: u8 = 0xA2;
const TCG_SECURITY_PROTOCOL: u8 = 0x01;
const WMI_NEXT_TIMEOUT_MS: i32 = 30_000;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeCheck {
    /// Canonical volume GUID path with trailing backslash (`\\?\Volume{uuid}\`), for VSS and WMI.
    pub volume_guid: String,
    /// Canonical volume GUID device path without trailing backslash (`\\?\Volume{uuid}`), for `CreateFileW`.
    pub volume_device: String,
    pub extents: Vec<DiskExtent>,
    pub is_dynamic: bool,
}

fn resolve_canonical_volume_guid(volume: &str) -> anyhow::Result<(String, String)> {
    let mount_root = normalize_volume(volume)?;
    let resolved = volume_guid_for_mount_point(&mount_root)?;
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
    let mut query_slot = MaybeUninit::<STORAGE_PROPERTY_QUERY>::zeroed();
    let qp = query_slot.as_mut_ptr();
    // SAFETY: `query_slot` is zero-initialized in place (including tail padding) so no uninit
    // bytes are exposed to `DeviceIoControl`.
    unsafe {
        (&raw mut (*qp).PropertyId).write(StorageAdapterProperty);
        (&raw mut (*qp).QueryType).write(PropertyStandardQuery);
    }
    let mut desc_buf = [0u8; size_of::<STORAGE_ADAPTER_DESCRIPTOR>()];
    // SAFETY: `query_slot` is fully initialized (including padding) and `desc_buf` is valid
    // writable storage for buffered `IOCTL_STORAGE_QUERY_PROPERTY`; decoding raw bytes avoids
    // Rust `bool` validity UB on `STORAGE_ADAPTER_DESCRIPTOR`'s `BOOLEAN` fields.
    let res = unsafe {
        device_io_control(
            disk_handle,
            None,
            IOCTL_STORAGE_QUERY_PROPERTY,
            query_slot.as_ptr().cast(),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            desc_buf.as_mut_ptr().cast(),
            desc_buf.len() as u32,
        )
    };
    const MAX_ADAPTER_ALIGNMENT: usize = 65_536;
    const MASK_OFF: usize = offset_of!(STORAGE_ADAPTER_DESCRIPTOR, AlignmentMask);
    const MIN_LEN: usize = MASK_OFF + size_of::<u32>();
    match res {
        Ok(returned) if (returned as usize) >= MIN_LEN => {
            let mask = u32::from_le_bytes(desc_buf[MASK_OFF..MIN_LEN].try_into().expect("4-byte AlignmentMask"));
            (mask as usize).saturating_add(1).clamp(4096, MAX_ADAPTER_ALIGNMENT)
        }
        _ => 4096,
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

struct WmiBitLockerSession {
    // Field order is load-bearing: release `IWbemServices` before `ComGuard` uninitializes COM.
    services: Option<ComPtr<IWbemServices>>,
    _com: ComGuard,
}

impl WmiBitLockerSession {
    fn connect() -> anyhow::Result<Self> {
        let com = ComGuard::init()?;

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
            return Ok(Self { services: None, _com: com });
        }
        if hr < 0 {
            bail!("IWbemLocator::ConnectServer(MicrosoftVolumeEncryption) failed: {}", format_hresult(hr));
        }
        // SAFETY: `ConnectServer` succeeded and transferred one `IWbemServices` reference.
        let services =
            unsafe { ComPtr::from_raw(raw_services) }.context("ConnectServer returned null IWbemServices")?;
        // SAFETY: `services` is a valid `IWbemServices` COM proxy.
        unsafe { set_wmi_proxy_blanket(services.as_raw().cast(), "IWbemServices") }?;
        Ok(Self { services: Some(services), _com: com })
    }

    fn check_volume(&self, volume_guid: &str) -> anyhow::Result<bool> {
        let Some(services) = &self.services else {
            return Ok(false);
        };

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
                ((*vtbl).next)(enumerator.as_raw(), WMI_NEXT_TIMEOUT_MS, 1, &mut raw_obj, &mut returned)
            };
            // Check `WBEM_S_TIMEDOUT` before `returned == 0` because it is a positive `S_*` status with 0 rows.
            if hr == WBEM_S_TIMEDOUT {
                bail!(
                    "IEnumWbemClassObject::Next timed out after {WMI_NEXT_TIMEOUT_MS}ms querying BitLocker status for {volume_guid}"
                );
            }
            if hr < 0 {
                bail!("IEnumWbemClassObject::Next failed: {}", format_hresult(hr));
            }
            // Wrap any returned COM object before checking `WBEM_S_FALSE` so a final-row
            // `WBEM_S_FALSE` + `returned == 1` response never leaks `raw_obj` or skips verification.
            // SAFETY: `Next` succeeded (`hr >= 0`) with `returned > 0`, transferring one `IWbemClassObject` reference.
            let obj = if returned > 0 { unsafe { ComPtr::from_raw(raw_obj) } } else { None };
            if returned == 0 {
                break;
            }
            let obj = obj.context("WMI enumerator returned null object")?;

            // SAFETY: `w!("__PATH")` is a static NUL-terminated UTF-16 literal.
            let path_var = unsafe { wmi_get(&obj, w!("__PATH"), "__PATH") }?;
            let obj_path = path_var.as_bstr().context("Win32_EncryptableVolume.__PATH is not a non-null BSTR")?;

            // SAFETY: `obj_path` points into live `path_var` and `w!("ConversionStatus")` is static UTF-16.
            let conv = unsafe {
                exec_wmi_u32_method(
                    services,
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
                    services,
                    obj_path,
                    &m_protection,
                    "GetProtectionStatus",
                    w!("ProtectionStatus"),
                    volume_guid,
                )
            }?;
            if prot != 0 {
                bail!(
                    "refusing volume {volume_guid}: BitLocker protection is enabled or locked (ProtectionStatus={prot})"
                );
            }
            matched_any_row = true;
            if hr == WBEM_S_FALSE {
                break;
            }
        }

        if !matched_any_row {
            log::warn!(
                "WMI Win32_EncryptableVolume returned 0 rows for {volume_guid}; requiring raw boot-sector verification"
            );
        }
        Ok(matched_any_row)
    }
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

    let mut buf = PageAlignedBuf::new(read_len).context("allocating aligned boot-sector buffer")?;
    let read_bytes = read_aligned(&handle, &drive_path, aligned_off, &mut buf, read_len)?;
    if read_bytes < delta + 11 {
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
    let mut aptd_slot = MaybeUninit::<ATA_PASS_THROUGH_DIRECT>::zeroed();
    let p = aptd_slot.as_mut_ptr();
    // SAFETY: `aptd_slot` is zero-initialized in place (including padding) so no uninit bytes are
    // passed to `DeviceIoControl`; all fields written below are plain C integers/pointers/bytes.
    unsafe {
        (&raw mut (*p).Length).write(size_of::<ATA_PASS_THROUGH_DIRECT>() as u16);
        (&raw mut (*p).AtaFlags).write(if use_dma {
            (ATA_FLAGS_DATA_IN | ATA_FLAGS_USE_DMA) as u16
        } else {
            ATA_FLAGS_DATA_IN as u16
        });
        (&raw mut (*p).DataTransferLength).write(OPAL_DISCOVERY_BYTES as u32);
        (&raw mut (*p).TimeOutValue).write(10);
        (&raw mut (*p).DataBuffer).write(dma_buf.as_mut_ptr().cast());
        // ACS-4 TRUSTED RECEIVE: Features=0x01 (TCG), SectorCount=4 (2048 B), LbaMid=0x01, LbaHigh=0x00.
        (&raw mut (*p).CurrentTaskFile).write([
            TCG_SECURITY_PROTOCOL,
            (OPAL_DISCOVERY_BYTES / 512) as u8,
            0,
            0x01,
            0x00,
            0,
            if use_dma { ATA_CMD_TRUSTED_RECEIVE_DMA } else { ATA_CMD_TRUSTED_RECEIVE_PIO },
            0,
        ]);
    }
    let ptr: *mut c_void = p.cast();

    // SAFETY: `ptr` points to zero-initialized `ATA_PASS_THROUGH_DIRECT` (both in/out derived from
    // one `*mut c_void` to satisfy Stacked Borrows), and `DataBuffer` points to adapter-aligned `dma_buf`.
    if let Err((err, _)) = unsafe {
        device_io_control(
            handle,
            None,
            IOCTL_ATA_PASS_THROUGH_DIRECT,
            ptr.cast_const(),
            size_of::<ATA_PASS_THROUGH_DIRECT>() as u32,
            ptr,
            size_of::<ATA_PASS_THROUGH_DIRECT>() as u32,
        )
    } {
        if matches!(err, ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_IO_DEVICE) {
            return Ok(PassthroughOutcome::Unsupported);
        }
        return Err(win32_io_error(err)).context("IOCTL_ATA_PASS_THROUGH_DIRECT(TRUSTED RECEIVE)");
    }

    // SAFETY: `aptd_slot` was zero-initialized before `DeviceIoControl` populated output fields.
    let aptd = unsafe { aptd_slot.assume_init() };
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
    for attempt in 0..2 {
        dma_buf.as_mut_slice().fill(0);
        let mut req_slot = MaybeUninit::<SptdWithSense>::zeroed();
        let p = req_slot.as_mut_ptr();
        // SAFETY: `req_slot` is zero-initialized in place (including padding) so no uninit bytes
        // are passed to `DeviceIoControl`; all fields written below are plain C integers/pointers/bytes.
        unsafe {
            let sptd = &raw mut (*p).sptd;
            (&raw mut (*sptd).Length).write(size_of::<SCSI_PASS_THROUGH_DIRECT>() as u16);
            (&raw mut (*sptd).CdbLength).write(12);
            (&raw mut (*sptd).SenseInfoLength).write(64);
            (&raw mut (*sptd).DataIn).write(SCSI_IOCTL_DATA_IN as u8);
            (&raw mut (*sptd).DataTransferLength).write(OPAL_DISCOVERY_BYTES as u32);
            (&raw mut (*sptd).TimeOutValue).write(10);
            (&raw mut (*sptd).DataBuffer).write(dma_buf.as_mut_ptr().cast());
            (&raw mut (*sptd).SenseInfoOffset).write(offset_of!(SptdWithSense, sense) as u32);
            // SPC-4 SECURITY PROTOCOL IN (0xA2), protocol 0x01 (TCG), ComID 0x0001, INC_512=0, len=2048 BE.
            let alloc_be = (OPAL_DISCOVERY_BYTES as u32).to_be_bytes();
            let mut cdb = [0u8; 16];
            cdb[0] = SCSI_OP_SECURITY_PROTOCOL_IN;
            cdb[1] = TCG_SECURITY_PROTOCOL;
            cdb[2] = 0x00;
            cdb[3] = 0x01;
            cdb[6..10].copy_from_slice(&alloc_be);
            (&raw mut (*sptd).Cdb).write(cdb);
        }
        let ptr: *mut c_void = p.cast();

        // SAFETY: `ptr` points to zero-initialized `SptdWithSense` (both in/out derived from one
        // `*mut c_void` to satisfy Stacked Borrows), followed by its 64-byte sense buffer at
        // `SenseInfoOffset`, and `DataBuffer` points to adapter-aligned `dma_buf`.
        if let Err((err, _)) = unsafe {
            device_io_control(
                handle,
                None,
                IOCTL_SCSI_PASS_THROUGH_DIRECT,
                ptr.cast_const(),
                size_of::<SptdWithSense>() as u32,
                ptr,
                size_of::<SptdWithSense>() as u32,
            )
        } {
            if matches!(err, ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_IO_DEVICE) {
                return Ok(PassthroughOutcome::Unsupported);
            }
            return Err(win32_io_error(err)).context("IOCTL_SCSI_PASS_THROUGH_DIRECT(SECURITY PROTOCOL IN)");
        }

        // SAFETY: `req_slot` was zero-initialized before `DeviceIoControl` populated output fields.
        let req = unsafe { req_slot.assume_init() };
        match req.sptd.ScsiStatus {
            SCSI_STATUS_GOOD => {
                return Ok(PassthroughOutcome::Data((req.sptd.DataTransferLength as usize).min(OPAL_DISCOVERY_BYTES)));
            }
            SCSI_STATUS_CHECK_CONDITION => {
                let sk = scsi_sense_key(&req.sense);
                if sk == Some(SCSI_SENSE_ILLEGAL_REQUEST) {
                    return Ok(PassthroughOutcome::Unsupported);
                }
                // Transient UNIT ATTENTION (e.g. bus reset / power-on) clears on retry per SPC-4.
                if sk == Some(SCSI_SENSE_UNIT_ATTENTION) && attempt == 0 {
                    continue;
                }
                bail!(
                    "SCSI SECURITY PROTOCOL IN returned CHECK CONDITION (sense_key={sk:?}, sense[0..4]={:02X?})",
                    &req.sense[..4]
                );
            }
            other => bail!("SCSI SECURITY PROTOCOL IN returned unexpected SCSI status 0x{other:02X}"),
        }
    }
    unreachable!("loop always returns on attempt 1")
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

fn open_and_check_disk_bus(disk_number: u32) -> anyhow::Result<(OwnedHandle, STORAGE_BUS_TYPE)> {
    let drive_path = format!(r"\\.\PhysicalDrive{disk_number}");
    let ro_handle = open_device(&drive_path, 0, FILE_SHARE_ALL, 0)?;
    let (bus_type, removable) =
        query_storage_bus(&ro_handle).with_context(|| format!("querying storage bus for {drive_path}"))?;
    check_bus_type(disk_number, bus_type, removable)?;
    Ok((ro_handle, bus_type))
}

pub fn check_volume(volume: &str) -> anyhow::Result<VolumeCheck> {
    let (volume_guid, volume_device) = resolve_canonical_volume_guid(volume)?;
    let extents = query_volume_extents(&volume_device)?;

    let unique_disks: BTreeSet<u32> = extents.iter().map(|e| e.disk_number).collect();
    let mut disk_info: Vec<(u32, STORAGE_BUS_TYPE, usize)> = Vec::with_capacity(unique_disks.len());
    let mut is_dynamic = false;

    for &disk_number in &unique_disks {
        let (ro_handle, bus_type) = open_and_check_disk_bus(disk_number)?;
        let alignment = query_adapter_alignment(&ro_handle);
        if is_dynamic_disk(&ro_handle, disk_number)? {
            is_dynamic = true;
        }
        disk_info.push((disk_number, bus_type, alignment));
    }

    // Layer 1 (WMI COM) + Layer 2 (raw boot sector below `fvevol` for single-extent basic volumes).
    // Fail closed if WMI could not verify a dynamic or multi-extent volume.
    let wmi = WmiBitLockerSession::connect()?;
    let wmi_checked = wmi.check_volume(&volume_guid)?;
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

pub fn check_disk_bus_non_removable(disk_number: u32) -> anyhow::Result<()> {
    let _ = open_and_check_disk_bus(disk_number)?;
    Ok(())
}

pub fn check_disk(disk_number: u32, is_system_disk: bool, probed: &ProbedDisk) -> anyhow::Result<()> {
    let drive_path = format!(r"\\.\PhysicalDrive{disk_number}");
    let (ro_handle, bus_type) = open_and_check_disk_bus(disk_number)?;
    let alignment = query_adapter_alignment(&ro_handle);

    let is_dynamic = probed.info.is_dynamic;
    if is_dynamic && !is_system_disk {
        bail!(
            "refusing {drive_path}: Windows Dynamic Disks (LDM) cannot be backed up as Disk sources \
             unless they are the system disk; add individual volumes with 'strata add <name> --volume <drive>' instead"
        );
    }

    let mut checked_wmi_guids = BTreeSet::new();
    let mut skip_vol_offsets = BTreeSet::new();
    for part in &probed.layout.partitions {
        if matches!(part.role, PartitionRole::Esp | PartitionRole::StrataCbtStore) {
            skip_vol_offsets.insert(part.start_offset);
        }
    }

    let mut wmi: Option<WmiBitLockerSession> = None;
    for vol in &probed.volumes {
        if skip_vol_offsets.contains(&vol.starting_offset) {
            continue;
        }
        let canon = normalize_volume(&vol.volume_guid)?;
        if checked_wmi_guids.insert(canon.clone()) {
            let session = match &wmi {
                Some(s) => s,
                None => wmi.insert(WmiBitLockerSession::connect()?),
            };
            let wmi_checked = session.check_volume(&canon)?;
            if vol.multi_extent && !wmi_checked {
                bail!(
                    "refusing {drive_path}: BitLocker WMI could not verify multi-extent volume {canon} and raw boot-sector fallback is only valid for single-extent volumes"
                );
            }
        }
    }

    let mut checked_raw_offsets = BTreeSet::new();
    for part in &probed.layout.partitions {
        if matches!(part.role, PartitionRole::Msr | PartitionRole::Esp | PartitionRole::StrataCbtStore) {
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
            if vol.multi_extent || skip_vol_offsets.contains(&vol.starting_offset) {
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
