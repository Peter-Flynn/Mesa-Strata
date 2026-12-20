//! Dynamic `vssapi.dll` requestor implementing header-verified `IVssBackupComponents` /
//! `IVssAsync` COM vtables with `VSS_BT_COPY` (`bBackupBootableSystemState = true`,
//! auto-recovery enabled) and RAII `AbortBackup` + `DeleteSnapshots` cleanup.

use std::ffi::c_void;
use std::mem::{align_of, offset_of, size_of};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, bail};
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
const VSS_ASYNC_POLL_MS: u32 = 1_000;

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
        // SAFETY: All-zeros is a valid initial state for `VSS_SNAPSHOT_PROP` out-param.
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

struct RawModule(HMODULE);

impl Drop for RawModule {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was obtained from `LoadLibraryExW` and is freed once after all VSS COM objects drop.
            unsafe {
                FreeLibrary(self.0);
            }
        }
    }
}

struct VssApiLib {
    _module: RawModule,
    create_bc: CreateVssBackupComponentsFn,
    free_props: VssFreeSnapshotPropertiesFn,
}

impl VssApiLib {
    fn load() -> anyhow::Result<Self> {
        // SAFETY: `LOAD_LIBRARY_SEARCH_SYSTEM32` restricts loading strictly to System32, preventing DLL hijacking.
        let module = unsafe { LoadLibraryExW(w!("vssapi.dll"), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return Err(last_os_error()).context("LoadLibraryExW(vssapi.dll)");
        }
        let guard = RawModule(module);

        // SAFETY: `module` is a valid loaded handle to `vssapi.dll`; export names are NUL-terminated C symbols.
        let create_raw = unsafe { GetProcAddress(guard.0, c"CreateVssBackupComponentsInternal".as_ptr().cast()) }
            .context("vssapi.dll missing export CreateVssBackupComponentsInternal")?;
        // SAFETY: Same loaded module, C-linkage export verified in `vsbackup.h`.
        let free_raw = unsafe { GetProcAddress(guard.0, c"VssFreeSnapshotPropertiesInternal".as_ptr().cast()) }
            .context("vssapi.dll missing export VssFreeSnapshotPropertiesInternal")?;

        // SAFETY: Export signatures match `vsbackup.h` (`STDAPICALLTYPE` / `APIENTRY`).
        let create_bc: CreateVssBackupComponentsFn = unsafe { std::mem::transmute(create_raw) };
        // SAFETY: Export signature matches `vsbackup.h`.
        let free_props: VssFreeSnapshotPropertiesFn = unsafe { std::mem::transmute(free_raw) };

        Ok(Self { _module: guard, create_bc, free_props })
    }
}

struct SnapshotPropGuard {
    prop: VSS_SNAPSHOT_PROP,
    free_fn: VssFreeSnapshotPropertiesFn,
}

impl Drop for SnapshotPropGuard {
    fn drop(&mut self) {
        // SAFETY: `self.prop` was populated by `GetSnapshotProperties` and `self.free_fn` points to
        // `VssFreeSnapshotPropertiesInternal` in the still-loaded `vssapi.dll`.
        unsafe {
            (self.free_fn)(&mut self.prop);
        }
    }
}

struct WriterMetadataGuard<'a> {
    bc: &'a ComPtr<IVssBackupComponents>,
}

impl Drop for WriterMetadataGuard<'_> {
    fn drop(&mut self) {
        // SAFETY: `self.bc` is a valid `IVssBackupComponents` pointer.
        unsafe {
            let vtbl = (*self.bc.as_raw()).vtbl;
            ((*vtbl).free_writer_metadata)(self.bc.as_raw());
        }
    }
}

fn check_hr(hr: HRESULT, label: &str) -> anyhow::Result<()> {
    if hr < 0 {
        bail!("VSS {label} failed with HRESULT {}", format_hresult(hr));
    }
    Ok(())
}

fn wait_vss_async(async_obj: ComPtr<IVssAsync>, cancel: &AtomicBool, step: &str) -> anyhow::Result<()> {
    loop {
        if cancel.load(Ordering::Acquire) {
            // SAFETY: `async_obj` is a valid `IVssAsync` pointer.
            unsafe {
                let vtbl = (*async_obj.as_raw()).vtbl;
                ((*vtbl).cancel)(async_obj.as_raw());
            }
            bail!("VSS {step} cancelled");
        }

        // SAFETY: `async_obj` is a valid `IVssAsync` pointer.
        let wait_hr = unsafe {
            let vtbl = (*async_obj.as_raw()).vtbl;
            ((*vtbl).wait)(async_obj.as_raw(), VSS_ASYNC_POLL_MS)
        };
        check_hr(wait_hr, &format!("{step}::Wait"))?;

        let mut status_hr: HRESULT = 0;
        // SAFETY: `async_obj` is valid and `status_hr` is a writable `HRESULT`; `pReserved` must be null.
        let query_hr = unsafe {
            let vtbl = (*async_obj.as_raw()).vtbl;
            ((*vtbl).query_status)(async_obj.as_raw(), &mut status_hr, null_mut())
        };
        check_hr(query_hr, &format!("{step}::QueryStatus"))?;

        if status_hr == VSS_S_ASYNC_PENDING {
            continue;
        }
        if status_hr == VSS_S_ASYNC_FINISHED {
            return Ok(());
        }
        if status_hr == VSS_S_ASYNC_CANCELLED {
            bail!("VSS {step} reported VSS_S_ASYNC_CANCELLED");
        }
        bail!("VSS {step} failed asynchronously with HRESULT {}", format_hresult(status_hr));
    }
}

/// RAII VSS snapshot guard.
///
/// Field declaration order is load-bearing: `Drop::drop` runs `AbortBackup` and `DeleteSnapshots`
/// while `bc`, `_com`, and `_lib` are all live, then Rust drops `bc` before `_com` and `_lib` so
/// `vssapi.dll` is never unloaded while `IVssBackupComponents` is still referenced.
pub struct VssSnapshot {
    bc: ComPtr<IVssBackupComponents>,
    snapshot_set_id: Option<GUID>,
    snapshot_id: GUID,
    device_object: String,
    completed: bool,
    _com: ComGuard,
    _lib: VssApiLib,
}

impl VssSnapshot {
    pub fn create(vol_guid_trailing_slash: &str, cancel: &AtomicBool) -> anyhow::Result<Self> {
        if !vol_guid_trailing_slash.ends_with('\\') {
            bail!("VSS volume path must include trailing backslash, got {vol_guid_trailing_slash:?}");
        }
        let com = ComGuard::init()?;
        let lib = VssApiLib::load()?;

        let mut raw_bc: *mut IVssBackupComponents = null_mut();
        // SAFETY: COM is initialized and `lib.create_bc` is `CreateVssBackupComponentsInternal`.
        let hr = unsafe { (lib.create_bc)(&mut raw_bc) };
        check_hr(hr, "CreateVssBackupComponentsInternal")?;
        // SAFETY: `CreateVssBackupComponentsInternal` succeeded and transferred one reference.
        let bc = unsafe { ComPtr::from_raw(raw_bc) }.context("CreateVssBackupComponentsInternal returned null")?;

        // SAFETY: `bc` is valid; null XML initializes a fresh backup state.
        let hr = unsafe {
            let vtbl = (*bc.as_raw()).vtbl;
            ((*vtbl).initialize_for_backup)(bc.as_raw(), null())
        };
        check_hr(hr, "InitializeForBackup")?;

        // `VSS_CTX_BACKUP` (0) creates an auto-release writer-involved snapshot with auto-recovery enabled.
        // SAFETY: `bc` is initialized for backup.
        let hr = unsafe {
            let vtbl = (*bc.as_raw()).vtbl;
            ((*vtbl).set_context)(bc.as_raw(), VSS_CTX_BACKUP)
        };
        check_hr(hr, "SetContext(VSS_CTX_BACKUP)")?;

        // SAFETY: `bSelectComponents=0`, `bBackupBootableSystemState=1`, `VSS_BT_COPY=5`, `bPartialFileSupport=0`.
        let hr = unsafe {
            let vtbl = (*bc.as_raw()).vtbl;
            ((*vtbl).set_backup_state)(bc.as_raw(), 0, 1, VSS_BT_COPY, 0)
        };
        check_hr(hr, "SetBackupState(VSS_BT_COPY)")?;

        {
            let mut raw_async: *mut IVssAsync = null_mut();
            // SAFETY: `bc` is initialized; `raw_async` receives a newly owned `IVssAsync`.
            let hr = unsafe {
                let vtbl = (*bc.as_raw()).vtbl;
                ((*vtbl).gather_writer_metadata)(bc.as_raw(), &mut raw_async)
            };
            check_hr(hr, "GatherWriterMetadata")?;
            let _free_guard = WriterMetadataGuard { bc: &bc };
            // SAFETY: `GatherWriterMetadata` succeeded and transferred one `IVssAsync` reference.
            let async_obj =
                unsafe { ComPtr::from_raw(raw_async) }.context("GatherWriterMetadata returned null IVssAsync")?;
            wait_vss_async(async_obj, cancel, "GatherWriterMetadata")?;
        }

        let mut snap_set_id = GUID_NULL;
        // SAFETY: `bc` is initialized and `snap_set_id` is a valid writable `GUID`.
        let hr = unsafe {
            let vtbl = (*bc.as_raw()).vtbl;
            ((*vtbl).start_snapshot_set)(bc.as_raw(), &mut snap_set_id)
        };
        check_hr(hr, "StartSnapshotSet")?;

        // Construct RAII guard immediately after `StartSnapshotSet` so any error or cancellation
        // during Add/Prepare/Do/GetProperties still invokes `AbortBackup` and `DeleteSnapshots`.
        let mut snap = Self {
            bc,
            snapshot_set_id: Some(snap_set_id),
            snapshot_id: GUID_NULL,
            device_object: String::new(),
            completed: false,
            _com: com,
            _lib: lib,
        };

        let mut vol_wide = to_wide(vol_guid_trailing_slash);
        let mut snap_id = GUID_NULL;
        // SAFETY: `vol_wide` is NUL-terminated UTF-16 (`VSS_PWSZ`), `VssId(GUID_NULL)` is 16-byte aligned on x64
        // and selects the default system provider.
        let hr = unsafe {
            let vtbl = (*snap.bc.as_raw()).vtbl;
            ((*vtbl).add_to_snapshot_set)(snap.bc.as_raw(), vol_wide.as_mut_ptr(), VssId(GUID_NULL), &mut snap_id)
        };
        check_hr(hr, "AddToSnapshotSet")?;
        snap.snapshot_id = snap_id;

        let mut raw_async: *mut IVssAsync = null_mut();
        // SAFETY: `snap.bc` is valid and has a snapshot volume added.
        let hr = unsafe {
            let vtbl = (*snap.bc.as_raw()).vtbl;
            ((*vtbl).prepare_for_backup)(snap.bc.as_raw(), &mut raw_async)
        };
        check_hr(hr, "PrepareForBackup")?;
        // SAFETY: `PrepareForBackup` succeeded and transferred one `IVssAsync` reference.
        let async_obj = unsafe { ComPtr::from_raw(raw_async) }.context("PrepareForBackup returned null IVssAsync")?;
        wait_vss_async(async_obj, cancel, "PrepareForBackup")?;

        let mut raw_async: *mut IVssAsync = null_mut();
        // SAFETY: `PrepareForBackup` completed; `DoSnapshotSet` creates the shadow copy.
        let hr = unsafe {
            let vtbl = (*snap.bc.as_raw()).vtbl;
            ((*vtbl).do_snapshot_set)(snap.bc.as_raw(), &mut raw_async)
        };
        check_hr(hr, "DoSnapshotSet")?;
        // SAFETY: `DoSnapshotSet` succeeded and transferred one `IVssAsync` reference.
        let async_obj = unsafe { ComPtr::from_raw(raw_async) }.context("DoSnapshotSet returned null IVssAsync")?;
        wait_vss_async(async_obj, cancel, "DoSnapshotSet")?;

        let mut prop_guard = SnapshotPropGuard { prop: VSS_SNAPSHOT_PROP::default(), free_fn: snap._lib.free_props };
        // SAFETY: `snap.snapshot_id` was created by `DoSnapshotSet`; `VssId` enforces Win64 16-byte stack alignment
        // and `prop_guard` frees all allocated strings on drop.
        let hr = unsafe {
            let vtbl = (*snap.bc.as_raw()).vtbl;
            ((*vtbl).get_snapshot_properties)(snap.bc.as_raw(), VssId(snap.snapshot_id), &mut prop_guard.prop)
        };
        check_hr(hr, "GetSnapshotProperties")?;
        if prop_guard.prop.m_pwszSnapshotDeviceObject.is_null() {
            bail!("VSS GetSnapshotProperties returned null m_pwszSnapshotDeviceObject");
        }
        // SAFETY: `m_pwszSnapshotDeviceObject` is a valid NUL-terminated UTF-16 string owned by `prop_guard`.
        snap.device_object = unsafe { from_wide_ptr(prop_guard.prop.m_pwszSnapshotDeviceObject) };
        drop(prop_guard);

        Ok(snap)
    }

    pub fn device_object(&self) -> &str {
        &self.device_object
    }

    pub fn snapshot_id(&self) -> GUID {
        self.snapshot_id
    }

    pub fn snapshot_set_id(&self) -> Option<GUID> {
        self.snapshot_set_id
    }

    pub fn complete(self, succeeded: bool) -> anyhow::Result<()> {
        let never_cancel = AtomicBool::new(false);
        self.complete_cancellable(succeeded, &never_cancel)
    }

    pub fn complete_cancellable(mut self, succeeded: bool, cancel: &AtomicBool) -> anyhow::Result<()> {
        let mut first_err: Option<anyhow::Error> = None;

        if succeeded {
            let mut raw_async: *mut IVssAsync = null_mut();
            // SAFETY: `self.bc` is valid and the backup phase is complete.
            let hr = unsafe {
                let vtbl = (*self.bc.as_raw()).vtbl;
                ((*vtbl).backup_complete)(self.bc.as_raw(), &mut raw_async)
            };
            if let Err(e) = check_hr(hr, "BackupComplete") {
                first_err = Some(e);
            } else {
                // SAFETY: `BackupComplete` succeeded and transferred one `IVssAsync` reference.
                match unsafe { ComPtr::from_raw(raw_async) } {
                    Some(async_obj) => {
                        if let Err(e) = wait_vss_async(async_obj, cancel, "BackupComplete") {
                            first_err = Some(e);
                        }
                    }
                    None => first_err = Some(anyhow::anyhow!("BackupComplete returned null IVssAsync")),
                }
            }
            self.completed = true;
        } else {
            // SAFETY: `self.bc` is valid; aborting notifies writers that backup did not succeed.
            let hr = unsafe {
                let vtbl = (*self.bc.as_raw()).vtbl;
                ((*vtbl).abort_backup)(self.bc.as_raw())
            };
            if let Err(e) = check_hr(hr, "AbortBackup") {
                log::warn!("{e}");
            }
            self.completed = true;
        }

        if let Some(set_id) = self.snapshot_set_id.take()
            && let Err(e) = self.delete_snapshot_set(set_id)
        {
            if succeeded {
                // Auto-release `VSS_CTX_BACKUP` snapshots may already be released after `BackupComplete`
                // (`VSS_E_OBJECT_NOT_FOUND`), so log cleanup errors without failing a committed backup.
                log::warn!("post-BackupComplete VSS DeleteSnapshots warning: {e}");
            } else if first_err.is_none() {
                first_err = Some(e);
            }
        }

        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn delete_snapshot_set(&self, set_id: GUID) -> anyhow::Result<()> {
        let mut deleted = 0i32;
        let mut nondeleted = GUID_NULL;
        // SAFETY: `self.bc` is valid; `VssId` enforces Win64 16-byte stack alignment and
        // `bForceDelete = 1` (`TRUE`) ensures cleanup of the entire snapshot set.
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
            // SAFETY: `self.bc` is still live because `Drop::drop` runs before struct fields are dropped.
            let hr = unsafe {
                let vtbl = (*self.bc.as_raw()).vtbl;
                ((*vtbl).abort_backup)(self.bc.as_raw())
            };
            if hr < 0 {
                log::warn!("VSS AbortBackup during Drop failed: {}", format_hresult(hr));
            }
            self.completed = true;
        }
        if let Some(set_id) = self.snapshot_set_id.take()
            && let Err(e) = self.delete_snapshot_set(set_id)
        {
            log::warn!("VSS DeleteSnapshots during Drop failed: {e}");
        }
    }
}
