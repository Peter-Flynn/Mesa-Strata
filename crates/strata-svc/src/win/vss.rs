//! Dynamic `vssapi.dll` requestor implementing header-verified `IVssBackupComponents` /
//! `IVssAsync` COM vtables with `VSS_BT_COPY` (`bBackupBootableSystemState = true`,
//! auto-recovery enabled) and RAII `AbortBackup` + `DeleteSnapshots` cleanup.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::fmt;
use std::mem::{align_of, offset_of, size_of};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, bail};
use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
use windows_sys::core::{BSTR, GUID, HRESULT, w};

use crate::win::{ComGuard, ComPtr, format_hresult, from_wide_ptr, last_os_error, to_wide};

const VSS_CTX_BACKUP: i32 = 0;
const VSS_BT_COPY: i32 = 5;
const VSS_OBJECT_SNAPSHOT_SET: i32 = 2;

const VSS_S_ASYNC_PENDING: HRESULT = 0x0004_2309_u32 as HRESULT;
const VSS_S_ASYNC_FINISHED: HRESULT = 0x0004_230A_u32 as HRESULT;
const VSS_S_ASYNC_CANCELLED: HRESULT = 0x0004_230B_u32 as HRESULT;
const VSS_E_OBJECT_NOT_FOUND: HRESULT = 0x8004_2308_u32 as HRESULT;
const VSS_E_VOLUME_NOT_SUPPORTED: HRESULT = 0x8004_230C_u32 as HRESULT;
const VSS_E_VOLUME_NOT_SUPPORTED_BY_PROVIDER: HRESULT = 0x8004_230E_u32 as HRESULT;
const VSS_ASYNC_POLL_MS: u32 = 1_000;
const VSS_PHASE_TIMEOUT: Duration = Duration::from_secs(600);
const VSS_COMPLETE_TIMEOUT: Duration = Duration::from_secs(60);
const VSS_CANCEL_DRAIN_POLL_MS: u32 = 500;
const VSS_CANCEL_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

const GUID_NULL: GUID = GUID::from_u128(0);

// Win64 x64 ABI passes >8-byte structs by hidden pointer to a 16-byte-aligned caller stack slot,
// while `windows_sys::core::GUID` only has 4-byte Rust alignment.
#[repr(C)]
#[cfg_attr(target_arch = "x86_64", repr(align(16)))]
#[derive(Clone, Copy)]
struct VssId(GUID);

#[repr(C)]
#[allow(non_snake_case)]
pub struct VSS_SNAPSHOT_PROP {
    pub m_SnapshotId: GUID,
    pub m_SnapshotSetId: GUID,
    pub m_lSnapshotsCount: i32,
    pub m_pwszSnapshotDeviceObject: *mut u16,
    pub m_pwszOriginalVolumeName: *mut u16,
    pub m_pwszOriginatingMachine: *mut u16,
    pub m_pwszServiceMachine: *mut u16,
    pub m_pwszExposedName: *mut u16,
    pub m_pwszExposedPath: *mut u16,
    pub m_ProviderId: GUID,
    pub m_lSnapshotAttributes: i32,
    pub m_tsCreationTimestamp: i64,
    pub m_eStatus: i32,
}

impl Default for VSS_SNAPSHOT_PROP {
    fn default() -> Self {
        // SAFETY: All fields of `VSS_SNAPSHOT_PROP` (GUIDs, integers, nullable pointers) accept
        // all-zero bit patterns as an initial out-parameter value.
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
struct IVssAsync {
    vtbl: *const IVssAsyncVtbl,
}

#[repr(C)]
struct IVssAsyncVtbl {
    query_interface: unsafe extern "system" fn(*mut IVssAsync, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut IVssAsync) -> u32,
    release: unsafe extern "system" fn(*mut IVssAsync) -> u32,
    cancel: unsafe extern "system" fn(*mut IVssAsync) -> HRESULT,
    wait: unsafe extern "system" fn(*mut IVssAsync, u32) -> HRESULT,
    query_status: unsafe extern "system" fn(*mut IVssAsync, *mut HRESULT, *mut i32) -> HRESULT,
}

#[repr(C)]
struct IVssBackupComponents {
    vtbl: *const IVssBackupComponentsVtbl,
}

#[repr(C)]
struct IVssBackupComponentsVtbl {
    query_interface: unsafe extern "system" fn(*mut IVssBackupComponents, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut IVssBackupComponents) -> u32,
    release: unsafe extern "system" fn(*mut IVssBackupComponents) -> u32,
    _get_writer_components_count: *const c_void,
    _get_writer_components: *const c_void,
    initialize_for_backup: unsafe extern "system" fn(*mut IVssBackupComponents, BSTR) -> HRESULT,
    // `boolean` in `rpcndr.h` / `vsbackup.h` is 1-byte `u8`, distinct from 4-byte `WINBOOL` (`i32`).
    set_backup_state: unsafe extern "system" fn(*mut IVssBackupComponents, u8, u8, i32, u8) -> HRESULT,
    _initialize_for_restore: *const c_void,
    _set_restore_state: *const c_void,
    gather_writer_metadata: unsafe extern "system" fn(*mut IVssBackupComponents, *mut *mut IVssAsync) -> HRESULT,
    _get_writer_metadata_count: *const c_void,
    _get_writer_metadata: *const c_void,
    free_writer_metadata: unsafe extern "system" fn(*mut IVssBackupComponents) -> HRESULT,
    _add_component: *const c_void,
    prepare_for_backup: unsafe extern "system" fn(*mut IVssBackupComponents, *mut *mut IVssAsync) -> HRESULT,
    abort_backup: unsafe extern "system" fn(*mut IVssBackupComponents) -> HRESULT,
    _writer_status_and_state: [*const c_void; 11],
    backup_complete: unsafe extern "system" fn(*mut IVssBackupComponents, *mut *mut IVssAsync) -> HRESULT,
    _restore_methods: [*const c_void; 7],
    set_context: unsafe extern "system" fn(*mut IVssBackupComponents, i32) -> HRESULT,
    start_snapshot_set: unsafe extern "system" fn(*mut IVssBackupComponents, *mut GUID) -> HRESULT,
    add_to_snapshot_set: unsafe extern "system" fn(*mut IVssBackupComponents, *mut u16, VssId, *mut GUID) -> HRESULT,
    do_snapshot_set: unsafe extern "system" fn(*mut IVssBackupComponents, *mut *mut IVssAsync) -> HRESULT,
    delete_snapshots:
        unsafe extern "system" fn(*mut IVssBackupComponents, VssId, i32, i32, *mut i32, *mut GUID) -> HRESULT,
    _import_snapshots: *const c_void,
    _break_snapshot_set: *const c_void,
    get_snapshot_properties:
        unsafe extern "system" fn(*mut IVssBackupComponents, VssId, *mut VSS_SNAPSHOT_PROP) -> HRESULT,
    _tail: [*const c_void; 8],
}

// Compile-time ABI checks verified against MinGW-w64 `vss.h` and `vsbackup.h`.
const _: () = {
    #[cfg(target_arch = "x86_64")]
    {
        assert!(align_of::<VssId>() == 16 && size_of::<VssId>() == 16);
    }
    #[cfg(target_pointer_width = "64")]
    {
        assert!(size_of::<VSS_SNAPSHOT_PROP>() == 128);
        assert!(offset_of!(VSS_SNAPSHOT_PROP, m_SnapshotId) == 0);
        assert!(offset_of!(VSS_SNAPSHOT_PROP, m_SnapshotSetId) == 16);
        assert!(offset_of!(VSS_SNAPSHOT_PROP, m_lSnapshotsCount) == 32);
        assert!(offset_of!(VSS_SNAPSHOT_PROP, m_pwszSnapshotDeviceObject) == 40);
        assert!(offset_of!(VSS_SNAPSHOT_PROP, m_ProviderId) == 88);
        assert!(offset_of!(VSS_SNAPSHOT_PROP, m_tsCreationTimestamp) == 112);
        assert!(offset_of!(VSS_SNAPSHOT_PROP, m_eStatus) == 120);
    }
    const PTR: usize = size_of::<*const c_void>();
    assert!(size_of::<IVssAsyncVtbl>() == 6 * PTR);
    assert!(offset_of!(IVssAsyncVtbl, cancel) == 3 * PTR);
    assert!(offset_of!(IVssAsyncVtbl, wait) == 4 * PTR);
    assert!(offset_of!(IVssAsyncVtbl, query_status) == 5 * PTR);

    assert!(size_of::<IVssBackupComponentsVtbl>() == 51 * PTR);
    assert!(offset_of!(IVssBackupComponentsVtbl, initialize_for_backup) == 5 * PTR);
    assert!(offset_of!(IVssBackupComponentsVtbl, set_backup_state) == 6 * PTR);
    assert!(offset_of!(IVssBackupComponentsVtbl, gather_writer_metadata) == 9 * PTR);
    assert!(offset_of!(IVssBackupComponentsVtbl, free_writer_metadata) == 12 * PTR);
    assert!(offset_of!(IVssBackupComponentsVtbl, prepare_for_backup) == 14 * PTR);
    assert!(offset_of!(IVssBackupComponentsVtbl, abort_backup) == 15 * PTR);
    assert!(offset_of!(IVssBackupComponentsVtbl, backup_complete) == 27 * PTR);
    assert!(offset_of!(IVssBackupComponentsVtbl, set_context) == 35 * PTR);
    assert!(offset_of!(IVssBackupComponentsVtbl, start_snapshot_set) == 36 * PTR);
    assert!(offset_of!(IVssBackupComponentsVtbl, add_to_snapshot_set) == 37 * PTR);
    assert!(offset_of!(IVssBackupComponentsVtbl, do_snapshot_set) == 38 * PTR);
    assert!(offset_of!(IVssBackupComponentsVtbl, delete_snapshots) == 39 * PTR);
    assert!(offset_of!(IVssBackupComponentsVtbl, get_snapshot_properties) == 42 * PTR);
};

type CreateVssBackupComponentsFn = unsafe extern "system" fn(*mut *mut IVssBackupComponents) -> HRESULT;
type VssFreeSnapshotPropertiesFn = unsafe extern "system" fn(*mut VSS_SNAPSHOT_PROP);

struct TempModule(HMODULE);

impl Drop for TempModule {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Only reached on export-lookup failure before pinning `vssapi.dll` for the process.
            unsafe {
                FreeLibrary(self.0);
            }
        }
    }
}

#[derive(Clone, Copy)]
struct VssApiLib {
    create_bc: CreateVssBackupComponentsFn,
    free_props: VssFreeSnapshotPropertiesFn,
}

// SAFETY: `VssApiLib` stores function pointers into `vssapi.dll`, which is loaded once for the
// lifetime of the process and never unloaded.
unsafe impl Send for VssApiLib {}
// SAFETY: Same as `Send`: `vssapi.dll` stays mapped for the lifetime of the process.
unsafe impl Sync for VssApiLib {}

static VSS_API_LIB: OnceLock<Result<VssApiLib, String>> = OnceLock::new();

impl VssApiLib {
    fn get() -> anyhow::Result<Self> {
        match VSS_API_LIB.get_or_init(|| Self::load().map_err(|e| format!("{e:#}"))) {
            Ok(lib) => Ok(*lib),
            Err(msg) => bail!("{msg}"),
        }
    }

    fn load() -> anyhow::Result<Self> {
        // SAFETY: `w!("vssapi.dll")` is a static NUL-terminated UTF-16 string and `hFile` is null
        // as required by `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)`.
        let module = unsafe { LoadLibraryExW(w!("vssapi.dll"), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return Err(last_os_error()).context("LoadLibraryExW(vssapi.dll)");
        }
        let guard = TempModule(module);

        // SAFETY: `guard.0` is a loaded `vssapi.dll` handle and the symbol name is NUL-terminated ASCII.
        let create_raw = unsafe { GetProcAddress(guard.0, c"CreateVssBackupComponentsInternal".as_ptr().cast()) }
            .context("vssapi.dll missing export CreateVssBackupComponentsInternal")?;
        // SAFETY: `guard.0` is a loaded `vssapi.dll` handle and the symbol name is NUL-terminated ASCII.
        let free_raw = unsafe { GetProcAddress(guard.0, c"VssFreeSnapshotPropertiesInternal".as_ptr().cast()) }
            .context("vssapi.dll missing export VssFreeSnapshotPropertiesInternal")?;

        // SAFETY: `CreateVssBackupComponentsInternal` in `vsbackup.h` has C-linkage `STDAPICALLTYPE`
        // signature matching `CreateVssBackupComponentsFn`.
        let create_bc: CreateVssBackupComponentsFn = unsafe { std::mem::transmute(create_raw) };
        // SAFETY: `VssFreeSnapshotPropertiesInternal` in `vsbackup.h` has C-linkage `STDAPICALLTYPE`
        // signature matching `VssFreeSnapshotPropertiesFn`.
        let free_props: VssFreeSnapshotPropertiesFn = unsafe { std::mem::transmute(free_raw) };

        // Pin `vssapi.dll` for the lifetime of the process so COM proxies never outlive the DLL.
        std::mem::forget(guard);
        Ok(Self { create_bc, free_props })
    }
}

#[derive(Debug)]
struct VssHrError {
    label: String,
    hr: HRESULT,
}

impl fmt::Display for VssHrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VSS {} failed with HRESULT {}", self.label, format_hresult(self.hr))
    }
}

impl std::error::Error for VssHrError {}

pub fn is_vss_volume_not_supported(err: &anyhow::Error) -> bool {
    err.chain()
        .find_map(|c| c.downcast_ref::<VssHrError>())
        .is_some_and(|e| matches!(e.hr, VSS_E_VOLUME_NOT_SUPPORTED | VSS_E_VOLUME_NOT_SUPPORTED_BY_PROVIDER))
}

fn is_vss_object_not_found(err: &anyhow::Error) -> bool {
    err.chain().find_map(|c| c.downcast_ref::<VssHrError>()).is_some_and(|e| e.hr == VSS_E_OBJECT_NOT_FOUND)
}

struct SnapshotPropGuard {
    prop: VSS_SNAPSHOT_PROP,
    free_fn: VssFreeSnapshotPropertiesFn,
}

impl Drop for SnapshotPropGuard {
    fn drop(&mut self) {
        // SAFETY: `self.prop` was initialized by `GetSnapshotProperties`, and `self.free_fn` points
        // into the permanently loaded `vssapi.dll`.
        unsafe {
            (self.free_fn)(&mut self.prop);
        }
    }
}

struct WriterMetadataGuard<'a> {
    bc: &'a ComPtr<IVssBackupComponents>,
    settled: bool,
}

impl Drop for WriterMetadataGuard<'_> {
    fn drop(&mut self) {
        if !self.settled {
            log::warn!("skipping VSS FreeWriterMetadata because GatherWriterMetadata did not settle");
            return;
        }
        // SAFETY: `self.bc` is a live `IVssBackupComponents` COM pointer whose vtable slot layout
        // is compile-time asserted against `vsbackup.h`, and `GatherWriterMetadata` has settled.
        unsafe {
            let vtbl = (*self.bc.as_raw()).vtbl;
            ((*vtbl).free_writer_metadata)(self.bc.as_raw());
        }
    }
}

fn check_hr(hr: HRESULT, label: &str) -> anyhow::Result<()> {
    if hr < 0 {
        return Err(anyhow::Error::new(VssHrError { label: label.to_string(), hr }));
    }
    Ok(())
}

fn cancel_and_drain_async(async_obj: &ComPtr<IVssAsync>) -> bool {
    // SAFETY: `async_obj` is a live `IVssAsync` COM pointer with compile-time asserted `cancel` slot.
    unsafe {
        let vtbl = (*async_obj.as_raw()).vtbl;
        ((*vtbl).cancel)(async_obj.as_raw());
    }
    let deadline = Instant::now() + VSS_CANCEL_DRAIN_TIMEOUT;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let wait_ms = (deadline - now).as_millis().clamp(1, u128::from(VSS_CANCEL_DRAIN_POLL_MS)) as u32;
        // SAFETY: `async_obj` is a live `IVssAsync` COM pointer with compile-time asserted `wait` slot.
        let wait_hr = unsafe {
            let vtbl = (*async_obj.as_raw()).vtbl;
            ((*vtbl).wait)(async_obj.as_raw(), wait_ms)
        };
        if wait_hr < 0 {
            return false;
        }
        let mut status_hr: HRESULT = 0;
        // SAFETY: `async_obj` is a live `IVssAsync` COM pointer and `status_hr` is a writable stack local.
        let query_hr = unsafe {
            let vtbl = (*async_obj.as_raw()).vtbl;
            ((*vtbl).query_status)(async_obj.as_raw(), &mut status_hr, null_mut())
        };
        if query_hr < 0 {
            return false;
        }
        if status_hr != VSS_S_ASYNC_PENDING {
            return true;
        }
    }
}

fn wait_vss_async(
    async_obj: ComPtr<IVssAsync>,
    cancel: &AtomicBool,
    step: &str,
    timeout: Duration,
) -> Result<(), (anyhow::Error, bool)> {
    let deadline = Instant::now() + timeout;
    loop {
        if cancel.load(Ordering::Acquire) {
            let settled = cancel_and_drain_async(&async_obj);
            return Err((anyhow!("VSS {step} cancelled"), settled));
        }
        let now = Instant::now();
        if now >= deadline {
            let settled = cancel_and_drain_async(&async_obj);
            return Err((anyhow!("VSS {step} timed out after {}s", timeout.as_secs()), settled));
        }
        let wait_ms = (deadline - now).as_millis().clamp(1, u128::from(VSS_ASYNC_POLL_MS)) as u32;

        // SAFETY: `async_obj` is a live `IVssAsync` COM pointer with compile-time asserted `wait` slot.
        let wait_hr = unsafe {
            let vtbl = (*async_obj.as_raw()).vtbl;
            ((*vtbl).wait)(async_obj.as_raw(), wait_ms)
        };
        if let Err(err) = check_hr(wait_hr, &format!("{step}::Wait")) {
            return Err((err, false));
        }

        let mut status_hr: HRESULT = 0;
        // SAFETY: `async_obj` is a live `IVssAsync` COM pointer, `status_hr` is a writable stack
        // local, and `pReserved` is null per `IVssAsync::QueryStatus`.
        let query_hr = unsafe {
            let vtbl = (*async_obj.as_raw()).vtbl;
            ((*vtbl).query_status)(async_obj.as_raw(), &mut status_hr, null_mut())
        };
        if let Err(err) = check_hr(query_hr, &format!("{step}::QueryStatus")) {
            return Err((err, false));
        }

        if status_hr == VSS_S_ASYNC_PENDING {
            continue;
        }
        if status_hr == VSS_S_ASYNC_FINISHED {
            return Ok(());
        }
        if status_hr == VSS_S_ASYNC_CANCELLED {
            return Err((anyhow!("VSS {step} reported VSS_S_ASYNC_CANCELLED"), true));
        }
        return Err((anyhow::Error::new(VssHrError { label: format!("{step} (async)"), hr: status_hr }), true));
    }
}

fn run_vss_async_settled(
    bc: &ComPtr<IVssBackupComponents>,
    method: fn(
        &IVssBackupComponentsVtbl,
    ) -> unsafe extern "system" fn(*mut IVssBackupComponents, *mut *mut IVssAsync) -> HRESULT,
    cancel: &AtomicBool,
    step: &str,
    timeout: Duration,
) -> Result<(), (anyhow::Error, bool)> {
    let mut raw_async: *mut IVssAsync = null_mut();
    // SAFETY: `bc` is a live `IVssBackupComponents` COM pointer, `method` selects a compile-time
    // asserted vtable slot, and `raw_async` is a writable out-pointer.
    let hr = unsafe {
        let vtbl = &*(*bc.as_raw()).vtbl;
        (method(vtbl))(bc.as_raw(), &mut raw_async)
    };
    if let Err(err) = check_hr(hr, step) {
        return Err((err, true));
    }
    // SAFETY: `step` succeeded and transferred one owned `IVssAsync` COM reference (inherits `IUnknown`).
    let async_obj = match unsafe { ComPtr::from_raw(raw_async) } {
        Some(obj) => obj,
        None => return Err((anyhow!("{step} returned null IVssAsync"), true)),
    };
    wait_vss_async(async_obj, cancel, step, timeout)
}

fn run_vss_async(
    bc: &ComPtr<IVssBackupComponents>,
    method: fn(
        &IVssBackupComponentsVtbl,
    ) -> unsafe extern "system" fn(*mut IVssBackupComponents, *mut *mut IVssAsync) -> HRESULT,
    cancel: &AtomicBool,
    step: &str,
    timeout: Duration,
) -> anyhow::Result<()> {
    run_vss_async_settled(bc, method, cancel, step, timeout).map_err(|(err, _)| err)
}

/// RAII VSS snapshot guard.
///
/// Field declaration order is load-bearing: `Drop::drop` runs `AbortBackup` and `DeleteSnapshots`
/// while `bc` and `_com` are live, then Rust drops `bc` before `_com` releases the COM apartment.
pub struct VssSnapshot {
    bc: ComPtr<IVssBackupComponents>,
    snapshot_set_id: Option<GUID>,
    do_snapshot_started: bool,
    device_objects: BTreeMap<String, String>,
    completed: bool,
    free_props: VssFreeSnapshotPropertiesFn,
    _com: ComGuard,
}

impl VssSnapshot {
    pub fn create(vol_guid_trailing_slash: &str, cancel: &AtomicBool) -> anyhow::Result<Self> {
        Self::create_set(&[vol_guid_trailing_slash], &BTreeSet::new(), cancel)
    }

    pub fn create_set(
        vol_guids: &[&str],
        optional_guids: &BTreeSet<String>,
        cancel: &AtomicBool,
    ) -> anyhow::Result<Self> {
        if cancel.load(Ordering::Acquire) {
            bail!("VSS snapshot creation cancelled");
        }
        if vol_guids.is_empty() {
            bail!("VSS snapshot set requires at least one volume");
        }

        let mut deduped: Vec<(&str, String)> = Vec::with_capacity(vol_guids.len());
        let mut seen = BTreeSet::new();
        for &vol in vol_guids {
            if !vol.ends_with('\\') {
                bail!("VSS volume path must include trailing backslash, got {vol:?}");
            }
            let key = vol.to_ascii_lowercase();
            if seen.insert(key.clone()) {
                deduped.push((vol, key));
            }
        }
        let opt_lower: BTreeSet<String> = optional_guids.iter().map(|s| s.to_ascii_lowercase()).collect();

        let com = ComGuard::init()?;
        let lib = VssApiLib::get()?;

        let mut raw_bc: *mut IVssBackupComponents = null_mut();
        // SAFETY: COM MTA is initialized by `com`, `lib.create_bc` is `CreateVssBackupComponentsInternal`,
        // and `raw_bc` is a writable out-pointer.
        let hr = unsafe { (lib.create_bc)(&mut raw_bc) };
        check_hr(hr, "CreateVssBackupComponentsInternal")?;
        // SAFETY: `CreateVssBackupComponentsInternal` succeeded and transferred one owned
        // `IVssBackupComponents` COM reference (inherits `IUnknown`).
        let bc = unsafe { ComPtr::from_raw(raw_bc) }.context("CreateVssBackupComponentsInternal returned null")?;

        // SAFETY: `bc` is a live `IVssBackupComponents` pointer; null `BSTR` selects fresh backup state.
        let hr = unsafe {
            let vtbl = (*bc.as_raw()).vtbl;
            ((*vtbl).initialize_for_backup)(bc.as_raw(), null())
        };
        check_hr(hr, "InitializeForBackup")?;

        // `VSS_CTX_BACKUP` (0) creates an auto-release writer-involved snapshot with auto-recovery enabled.
        // SAFETY: `bc` is a live `IVssBackupComponents` pointer initialized for backup.
        let hr = unsafe {
            let vtbl = (*bc.as_raw()).vtbl;
            ((*vtbl).set_context)(bc.as_raw(), VSS_CTX_BACKUP)
        };
        check_hr(hr, "SetContext(VSS_CTX_BACKUP)")?;

        // SAFETY: `bc` is a live `IVssBackupComponents` pointer; `set_backup_state` takes 1-byte
        // `rpcndr.h` booleans (`bSelectComponents=0`, `bBackupBootableSystemState=1`, `bPartialFileSupport=0`).
        let hr = unsafe {
            let vtbl = (*bc.as_raw()).vtbl;
            ((*vtbl).set_backup_state)(bc.as_raw(), 0, 1, VSS_BT_COPY, 0)
        };
        check_hr(hr, "SetBackupState(VSS_BT_COPY)")?;

        {
            let mut free_guard = WriterMetadataGuard { bc: &bc, settled: false };
            match run_vss_async_settled(
                &bc,
                |v| v.gather_writer_metadata,
                cancel,
                "GatherWriterMetadata",
                VSS_PHASE_TIMEOUT,
            ) {
                Ok(()) => free_guard.settled = true,
                Err((err, settled)) => {
                    free_guard.settled = settled;
                    return Err(err);
                }
            }
        }

        let mut snap_set_id = GUID_NULL;
        // SAFETY: `bc` is a live `IVssBackupComponents` pointer and `snap_set_id` is a writable `GUID`.
        let hr = unsafe {
            let vtbl = (*bc.as_raw()).vtbl;
            ((*vtbl).start_snapshot_set)(bc.as_raw(), &mut snap_set_id)
        };
        check_hr(hr, "StartSnapshotSet")?;

        // Construct RAII guard immediately after `StartSnapshotSet` so any error or cancellation
        // during Add/Prepare/Do/GetProperties invokes `AbortBackup` (and `DeleteSnapshots` once
        // `DoSnapshotSet` has started).
        let mut snap = Self {
            bc,
            snapshot_set_id: Some(snap_set_id),
            do_snapshot_started: false,
            device_objects: BTreeMap::new(),
            completed: false,
            free_props: lib.free_props,
            _com: com,
        };

        let mut added: Vec<(String, GUID)> = Vec::with_capacity(deduped.len());
        for (vol, canon_key) in &deduped {
            if cancel.load(Ordering::Acquire) {
                bail!("VSS snapshot creation cancelled");
            }
            let mut vol_wide = to_wide(vol);
            let mut snap_id = GUID_NULL;
            // SAFETY: `snap.bc` is live, `vol_wide` is NUL-terminated UTF-16 (`VSS_PWSZ`), `VssId(GUID_NULL)`
            // enforces Win64 16-byte stack alignment, and `snap_id` is a writable stack local.
            let hr = unsafe {
                let vtbl = (*snap.bc.as_raw()).vtbl;
                ((*vtbl).add_to_snapshot_set)(snap.bc.as_raw(), vol_wide.as_mut_ptr(), VssId(GUID_NULL), &mut snap_id)
            };
            if hr < 0 {
                if opt_lower.contains(canon_key) {
                    log::warn!(
                        "VSS AddToSnapshotSet skipped optional volume {vol} ({}); falling back to volume lock + resync",
                        format_hresult(hr)
                    );
                    continue;
                }
                check_hr(hr, &format!("AddToSnapshotSet({vol})"))?;
            }
            added.push((canon_key.clone(), snap_id));
        }

        if added.is_empty() {
            // Every requested volume was optional and failed `AddToSnapshotSet`; abort the empty
            // set cleanly so callers fall back to `FSCTL_LOCK_VOLUME` + `resync()`.
            // SAFETY: `snap.bc` is a live `IVssBackupComponents` COM pointer.
            let _ = unsafe {
                let vtbl = (*snap.bc.as_raw()).vtbl;
                ((*vtbl).abort_backup)(snap.bc.as_raw())
            };
            snap.completed = true;
            snap.snapshot_set_id = None;
            return Ok(snap);
        }

        run_vss_async(&snap.bc, |v| v.prepare_for_backup, cancel, "PrepareForBackup", VSS_PHASE_TIMEOUT)?;
        snap.do_snapshot_started = true;
        run_vss_async(&snap.bc, |v| v.do_snapshot_set, cancel, "DoSnapshotSet", VSS_PHASE_TIMEOUT)?;

        for (canon_key, snap_id) in added {
            let mut prop_guard = SnapshotPropGuard { prop: VSS_SNAPSHOT_PROP::default(), free_fn: snap.free_props };
            // SAFETY: `snap.bc` is live, `VssId(snap_id)` enforces Win64 16-byte stack alignment, and
            // `prop_guard.prop` is a writable `VSS_SNAPSHOT_PROP` freed on drop.
            let hr = unsafe {
                let vtbl = (*snap.bc.as_raw()).vtbl;
                ((*vtbl).get_snapshot_properties)(snap.bc.as_raw(), VssId(snap_id), &mut prop_guard.prop)
            };
            check_hr(hr, &format!("GetSnapshotProperties({canon_key})"))?;
            if prop_guard.prop.m_pwszSnapshotDeviceObject.is_null() {
                bail!("VSS GetSnapshotProperties({canon_key}) returned null m_pwszSnapshotDeviceObject");
            }
            // SAFETY: `GetSnapshotProperties` succeeded and populated non-null NUL-terminated UTF-16
            // `m_pwszSnapshotDeviceObject`, which remains valid until `prop_guard` drops.
            let dev = unsafe { from_wide_ptr(prop_guard.prop.m_pwszSnapshotDeviceObject) };
            drop(prop_guard);
            snap.device_objects.insert(canon_key, dev);
        }

        Ok(snap)
    }

    pub fn device_object(&self) -> &str {
        self.device_objects.values().next().map(String::as_str).unwrap_or("")
    }

    pub fn device_object_for(&self, vol_guid_trailing_slash: &str) -> Option<&str> {
        self.device_objects.get(&vol_guid_trailing_slash.to_ascii_lowercase()).map(String::as_str)
    }

    pub fn complete(mut self) -> anyhow::Result<()> {
        if self.completed {
            return Ok(());
        }
        let never_cancel = AtomicBool::new(false);
        let res = run_vss_async(&self.bc, |v| v.backup_complete, &never_cancel, "BackupComplete", VSS_COMPLETE_TIMEOUT);
        self.completed = true;
        self.cleanup_snapshot_set("post-BackupComplete");
        res
    }

    fn cleanup_snapshot_set(&mut self, context: &str) {
        if !self.do_snapshot_started {
            self.snapshot_set_id = None;
            return;
        }
        if let Some(set_id) = self.snapshot_set_id.take()
            && let Err(e) = self.delete_snapshot_set(set_id)
        {
            // Auto-release `VSS_CTX_BACKUP` snapshots may already be released after `BackupComplete`
            // or `AbortBackup` (`VSS_E_OBJECT_NOT_FOUND`).
            if is_vss_object_not_found(&e) {
                log::debug!("{context} VSS DeleteSnapshots: snapshot set already released ({e})");
            } else {
                log::warn!("{context} VSS DeleteSnapshots warning: {e}");
            }
        }
    }

    fn delete_snapshot_set(&self, set_id: GUID) -> anyhow::Result<()> {
        let mut deleted = 0i32;
        let mut nondeleted = GUID_NULL;
        // SAFETY: `self.bc` is live, `VssId(set_id)` enforces Win64 16-byte stack alignment, and
        // `deleted`/`nondeleted` are writable stack locals.
        let hr = unsafe {
            let vtbl = (*self.bc.as_raw()).vtbl;
            ((*vtbl).delete_snapshots)(
                self.bc.as_raw(),
                VssId(set_id),
                VSS_OBJECT_SNAPSHOT_SET,
                1,
                &mut deleted,
                &mut nondeleted,
            )
        };
        check_hr(hr, "DeleteSnapshots")
    }
}

impl Drop for VssSnapshot {
    fn drop(&mut self) {
        if !self.completed {
            // SAFETY: `self.bc` is still live because `Drop::drop` runs before struct fields
            // (`bc`, `_com`) are dropped.
            let hr = unsafe {
                let vtbl = (*self.bc.as_raw()).vtbl;
                ((*vtbl).abort_backup)(self.bc.as_raw())
            };
            if hr < 0 {
                log::warn!("VSS AbortBackup during Drop failed: {}", format_hresult(hr));
            }
            self.completed = true;
        }
        self.cleanup_snapshot_set("Drop");
    }
}
