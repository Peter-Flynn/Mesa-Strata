/* SPDX-License-Identifier: CC0-1.0 */

#ifndef STRATA_DRIVER_H
#define STRATA_DRIVER_H

/*
 * Strata CBT KMDF 1.33+ Volume class UpperFilter driver (above volsnap.sys).
 *
 * Invariants:
 * - All code and pool allocations remain NonPagedNx (filters boot/paging/hibernate/dump
 *   volumes; zero allocations on the I/O hot path).
 * - Lock order: g_Global.VolumeListLock is a leaf lock protecting VolumeList (sorted by
 *   ascending InstanceId) and AttachedVolumeCount. VolumeListLock is NEVER held while
 *   acquiring vol->StateLock or calling StrataDrainWritePath(); callers WdfObjectReference
 *   vol->Device under VolumeListLock, release it, then acquire vol->StateLock.
 * - Neither VolumeListLock nor StateLock is touched in StrataPreprocessWrite or
 *   StrataPreprocessDeviceControl (<= DISPATCH_LEVEL).
 * - 2-slot cache-aware rundown: WriteRundown[ActiveRundownSlot] is active while the
 *   alternate slot stays run-down. StrataDrainWritePath() runs at PASSIVE_LEVEL under
 *   StateLock: re-initialize idle slot, Release-publish ActiveRundownSlot, wait old slot.
 */

/* Include ntifs.h before wdf.h so IOCTL_VOLSNAP_FLUSH_AND_HOLD_WRITES has no redefinition clash. */
#include <ntifs.h>
#include <wdf.h>
#include <wdmsec.h>
#include <ntdddisk.h>
#include <ntddvol.h>
#include <ntddstor.h>
#include <ntstrsafe.h>
#include <ntintsafe.h>
#include <bcrypt.h>

#include "strata_cbt_ioctl.h"
#include "cbt_core.h"

#define STRATA_POOL_TAG 'rCtS'
/* 3 consecutive boots without IOCTL_STRATA_CHECKIN trip fail-open passthrough mode. */
#define STRATA_MAX_BOOT_STRIKES 3u

typedef struct _STRATA_GLOBAL_CTX {
    WDFDRIVER Driver;
    WDFDEVICE ControlDevice;
    WDFWAITLOCK VolumeListLock;
    LIST_ENTRY VolumeList;
    ULONG AttachedVolumeCount;
    UCHAR BootId[16];
    volatile LONG64 NextInstanceId;
    volatile LONG BootStrikeCount;
    volatile LONG CheckedIn;
    BOOLEAN PassthroughMode;
    BOOLEAN DisabledByReg;
    BOOLEAN StrikeTripped;
} STRATA_GLOBAL_CTX, *PSTRATA_GLOBAL_CTX;

extern STRATA_GLOBAL_CTX g_Global;

typedef struct _STRATA_VOLUME_CTX {
    LIST_ENTRY ListEntry;
    WDFDEVICE Device;
    ULONG64 InstanceId;
    UNICODE_STRING PdoName;
    PEX_RUNDOWN_REF_CACHE_AWARE WriteRundown[2];
    volatile LONG ActiveRundownSlot;
    /* STRATA_BITMAP_STATE *, published via WritePointerRelease / ReadPointerAcquire. */
    PVOID volatile ActiveState;
    WDFWAITLOCK StateLock;
    WDFWORKITEM ResizeWorkItem;
    volatile LONG ResizePending;
    volatile LONG64 VolsnapFlushSeq;
    WDFFILEOBJECT OwnerFile;
    volatile LONG Suppressed;
    volatile LONG TrackingActive;
    BOOLEAN InVolumeList;
} STRATA_VOLUME_CTX, *PSTRATA_VOLUME_CTX;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(STRATA_VOLUME_CTX, StrataGetVolumeCtx)

typedef struct _STRATA_RESIZE_WORKITEM_CTX {
    WDFDEVICE VolumeDevice;
} STRATA_RESIZE_WORKITEM_CTX, *PSTRATA_RESIZE_WORKITEM_CTX;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(STRATA_RESIZE_WORKITEM_CTX, StrataGetResizeWorkItemCtx)

DRIVER_INITIALIZE DriverEntry;
DRIVER_REINITIALIZE StrataBootReinit;
EVT_WDF_DRIVER_DEVICE_ADD StrataEvtDeviceAdd;
EVT_WDF_DRIVER_UNLOAD StrataEvtDriverUnload;
EVT_WDF_DEVICE_SELF_MANAGED_IO_INIT StrataEvtSelfManagedIoInit;
EVT_WDF_DEVICE_SELF_MANAGED_IO_CLEANUP StrataEvtSelfManagedIoCleanup;
EVT_WDF_OBJECT_CONTEXT_CLEANUP StrataEvtVolumeCleanup;
EVT_WDFDEVICE_WDM_IRP_PREPROCESS StrataPreprocessWrite;
EVT_WDFDEVICE_WDM_IRP_PREPROCESS StrataPreprocessDeviceControl;
EVT_WDF_WORKITEM StrataResizeWorkItem;
EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL StrataEvtControlIoDeviceControl;
EVT_WDF_FILE_CLEANUP StrataEvtControlFileCleanup;

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
StrataCreateControlDevice(_In_ WDFDRIVER Driver);

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS StrataResetBootStrikes(VOID);

_IRQL_requires_(PASSIVE_LEVEL) _Requires_lock_held_(Vol->StateLock) VOID
StrataDrainWritePath(_Inout_ PSTRATA_VOLUME_CTX Vol);

_Must_inspect_result_ _IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS StrataAllocBitmapState(_In_ STRATA_U64 VolumeSizeBytes, _In_ STRATA_U32 InitialFlags,
                                _Outptr_ STRATA_BITMAP_STATE **OutState);

_IRQL_requires_max_(DISPATCH_LEVEL) VOID
StrataFreeBitmapState(_In_ _Post_invalid_ STRATA_BITMAP_STATE *State);

#endif /* STRATA_DRIVER_H */
