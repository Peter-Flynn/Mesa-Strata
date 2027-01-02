/* SPDX-License-Identifier: CC0-1.0 */

#ifndef STRATA_DRIVER_H
#define STRATA_DRIVER_H

/*
 * Strata CBT KMDF 1.33+ Volume class UpperFilter driver (above volsnap.sys).
 *
 * Invariants:
 * - All code and pool allocations remain NonPagedNx (filters boot/paging/hibernate/dump
 *   volumes; zero allocations on the I/O hot path).
 * - Lock order:
 *   - g_Global.BootGuardLock is a leaf lock serializing BootStrikeCount/CheckedIn updates in
 *     StrataBootReinit and StrataResetBootStrikes (never nested with StoreLock, VolumeListLock,
 *     ReconcileLock, or StateLock).
 *   - g_Store.Lock (StoreLock, KMUTEX in store.c) serializes Model 1B store config/flags
 *     (StoreConfigured, StorePartitionGuid, StoreInvalidatedByPassthrough and its registry sync
 *     via StrataStoreSyncInvalidatedRegistry), binding publication/retirement transitions, raw
 *     slot I/O, pending boot-merge entries, and LastChanceShutdown persistence. PnP enumeration,
 *     registration/unregistration, ZwOpenFile/ZwClose/IOCTL probes, and ObDereferenceObject are
 *     NEVER invoked while holding StoreLock. StoreLock may briefly acquire VolumeListLock (to
 *     snapshot WDFDEVICE references), vol->StateLock (for boot-time merge or shutdown bitmap
 *     reads), or leaf spinlock PostShutdownIrpLock (to publish ShutdownInvalidated = 1), and is
 *     NEVER acquired while holding BootGuardLock, VolumeListLock, ReconcileLock, StateLock, or
 *     PostShutdownIrpLock.
 *   - g_Global.VolumeListLock is a leaf lock protecting VolumeList (sorted by ascending
 *     InstanceId) and AttachedVolumeCount. VolumeListLock is NEVER held while acquiring
 *     StoreLock, vol->ReconcileLock, vol->StateLock, waiting on TeardownRundown, or calling
 *     StrataDrainWritePath(); callers WdfObjectReference vol->Device under VolumeListLock,
 *     release it, then acquire locks. StrataReconcileVolumeSize holds TeardownRundown across
 *     VolumeList insertion (strictly outside ReconcileLock and StateLock) so
 *     StrataEvtSelfManagedIoCleanup cannot finish unlinking before a late activation inserts Vol.
 *   - vol->ReconcileLock -> vol->StateLock serializes StrataReconcileVolumeSize. ReconcileLock
 *     is NEVER acquired in StrataEvtSelfManagedIoCleanup or while holding TeardownRundown,
 *     and is released before acquiring StoreLock or VolumeListLock. StrataFreeBitmapState()
 *     is never called while holding StateLock (the resize-failure retry path frees the drained
 *     old state under ReconcileLock before retrying allocation).
 * - Outside LastChanceShutdown, neither StoreLock, VolumeListLock, ReconcileLock, nor StateLock
 *   is touched in StrataPreprocessWrite or StrataPreprocessDeviceControl (<= DISPATCH_LEVEL).
 *   After LastChanceShutdown arms ShutdownCommitArmed, a late write or destructive DSM on a
 *   ShutdownPersisted volume releases WriteRundown first (holding zero locks), then calls
 *   StrataStoreInvalidateOrDeferIrp(): at PASSIVE_LEVEL it acquires StoreLock inline to flush
 *   CONSUMED before forwarding; at > PASSIVE_LEVEL it queues the pended IRP under leaf spinlock
 *   PostShutdownIrpLock to the preallocated PostShutdownWorkItem (PASSIVE_LEVEL), which flushes
 *   CONSUMED and forwards directly to the lower WDM device via IoCopyCurrentIrpStackLocationToNext
 *   + IoCallDriver (volume filters register no KMDF I/O queues). StrataEvtSelfManagedIoCleanup
 *   drops vol->StateLock before calling StrataStoreInvalidateForTeardown(), then sets
 *   TrackingEligible = -1, drains TeardownRundown, and runs the PostShutdownIrpLock publish
 *   barrier + unconditional WdfWorkItemFlush before KMDF detaches the filter device.
 * - Write-path synchronization uses one permanent TeardownRundown (allocated from ExAllocatePool2
 *   in DeviceAdd, run down strictly once in StrataEvtSelfManagedIoCleanup, freed in
 *   StrataEvtVolumeDestroy) paired with a monotonic 64-bit ActiveGen and per-CPU cache-line-aligned
 *   2-slot refcounts (CpuSlots[cpu].Ref[ActiveGen & 1]). StrataDrainWritePath() increments
 *   ActiveGen and waits for every CPU's old-slot refcount to reach zero without re-initializing
 *   rundown protection.
 */

/* Include ntifs.h before wdf.h so IOCTL_VOLSNAP_FLUSH_AND_HOLD_WRITES has no redefinition clash. */
#include <ntifs.h>
#include <wdf.h>
#include <wdmsec.h>
#include <ntdddisk.h>
#include <ntddvol.h>
#include <ntddstor.h>
#include <ntintsafe.h>
#include <bcrypt.h>

#include "strata_cbt_ioctl.h"
#include "cbt_core.h"
#include "cbt_store.h"

#define STRATA_POOL_TAG 'rCtS'
/* 3 consecutive boots without IOCTL_STRATA_CHECKIN trip fail-open passthrough mode. */
#define STRATA_MAX_BOOT_STRIKES 3u
/* 256 MiB dual-epoch bitmap cap covers volumes up to 64 TiB at 64 KiB block granularity. */
#define STRATA_MAX_VOLUME_BITMAP_POOL_BYTES (256ULL * 1024ULL * 1024ULL)
/* 512 MiB global bitmap cap allows a transient 2x resize peak of one 64 TiB volume. */
#define STRATA_MAX_TOTAL_BITMAP_POOL_BYTES (512ULL * 1024ULL * 1024ULL)
C_ASSERT((STRATA_MAX_VOLUME_BITMAP_POOL_BYTES % 2ULL) == 0ULL);
C_ASSERT(STRATA_MAX_VOLUME_BITMAP_POOL_BYTES <= STRATA_MAX_TOTAL_BITMAP_POOL_BYTES);
C_ASSERT(STRATA_MAX_TOTAL_BITMAP_POOL_BYTES <= (ULONG64)MAXLONGLONG);

/* Kernel allocation header keeping STRATA_BITMAP_STATE at offset 0 for exact pool release. */
typedef struct _STRATA_BITMAP_ALLOC {
    STRATA_BITMAP_STATE State;
    ULONG64 ReservedPoolBytes;
} STRATA_BITMAP_ALLOC, *PSTRATA_BITMAP_ALLOC;
C_ASSERT(FIELD_OFFSET(STRATA_BITMAP_ALLOC, State) == 0);

typedef struct _STRATA_GLOBAL_CTX {
    WDFDRIVER Driver;
    WDFDEVICE ControlDevice;
    WDFWAITLOCK BootGuardLock;
    WDFWAITLOCK VolumeListLock;
    LIST_ENTRY VolumeList;
    ULONG AttachedVolumeCount;
    UCHAR BootId[16];
    UCHAR StorePartitionGuid[16];
    volatile LONG64 NextInstanceId;
    volatile LONG64 BitmapPoolBytes;
    volatile LONG BootStrikeCount;
    volatile LONG CheckedIn;
    volatile LONG ShuttingDown;
    volatile LONG PostShutdownWriteSeen;
    volatile LONG StoreInvalidatedRegDirty;
    BOOLEAN PassthroughMode;
    BOOLEAN DisabledByReg;
    BOOLEAN StrikeTripped;
    BOOLEAN StoreConfigured;
    BOOLEAN StoreInvalidatedByPassthrough;
} STRATA_GLOBAL_CTX, *PSTRATA_GLOBAL_CTX;

extern STRATA_GLOBAL_CTX g_Global;

typedef struct _STRATA_CPU_SLOT {
    volatile LONG Ref[2];
    UCHAR Pad[SYSTEM_CACHE_ALIGNMENT_SIZE - (2u * sizeof(LONG))];
} STRATA_CPU_SLOT, *PSTRATA_CPU_SLOT;
C_ASSERT(sizeof(STRATA_CPU_SLOT) == SYSTEM_CACHE_ALIGNMENT_SIZE);

typedef struct _STRATA_WRITE_GUARD {
    ULONG Cpu;
    ULONG Slot;
} STRATA_WRITE_GUARD, *PSTRATA_WRITE_GUARD;

typedef struct _STRATA_VOLUME_CTX {
    PEX_RUNDOWN_REF_CACHE_AWARE TeardownRundown;
    PSTRATA_CPU_SLOT CpuSlots;
    ULONG CpuCount;
    volatile LONG Suppressed;
    volatile LONG64 ActiveGen;
    /* STRATA_BITMAP_STATE *, published via WritePointerRelease / ReadPointerAcquire. */
    PVOID volatile ActiveState;
    /* Tristate: 0 = pending SelfManagedIoInit, 1 = eligible, -1 = rejected or cleaned up. */
    volatile LONG TrackingEligible;
    volatile LONG UntrackedWriteObserved;
    /* Set to 1 in LastChanceShutdown Pass 1 only for non-store volumes persisted to the slot. */
    volatile LONG ShutdownPersisted;
    /* Separate hot write-path reads from control mutexes without DECLSPEC_CACHEALIGN (C4324). */
    UCHAR HotControlPad[SYSTEM_CACHE_ALIGNMENT_SIZE];
    KMUTEX StateLock;
    KMUTEX ReconcileLock;
    LIST_ENTRY ListEntry;
    WDFDEVICE Device;
    ULONG64 InstanceId;
    UNICODE_STRING PdoName;
    WDFWORKITEM ResizeWorkItem;
    volatile LONG ResizePending;
    volatile LONG64 VolsnapFlushSeq;
    WDFFILEOBJECT OwnerFile;
    UCHAR ContinuityId[16];
    UCHAR GptPartitionGuid[16];
    BOOLEAN HasGptPartitionGuid;
    BOOLEAN PersistedOnBoot;
    BOOLEAN TeardownDrained;
    BOOLEAN InVolumeList;
} STRATA_VOLUME_CTX, *PSTRATA_VOLUME_CTX;
C_ASSERT(FIELD_OFFSET(STRATA_VOLUME_CTX, HotControlPad) <= SYSTEM_CACHE_ALIGNMENT_SIZE);
C_ASSERT(FIELD_OFFSET(STRATA_VOLUME_CTX, StateLock) -
             FIELD_OFFSET(STRATA_VOLUME_CTX, HotControlPad) >=
         SYSTEM_CACHE_ALIGNMENT_SIZE);

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(STRATA_VOLUME_CTX, StrataGetVolumeCtx)

typedef struct _STRATA_RESIZE_WORKITEM_CTX {
    WDFDEVICE VolumeDevice;
} STRATA_RESIZE_WORKITEM_CTX, *PSTRATA_RESIZE_WORKITEM_CTX;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(STRATA_RESIZE_WORKITEM_CTX, StrataGetResizeWorkItemCtx)

typedef struct _STRATA_CONTROL_FILE_CTX {
    volatile LONG CleanedUp;
} STRATA_CONTROL_FILE_CTX, *PSTRATA_CONTROL_FILE_CTX;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(STRATA_CONTROL_FILE_CTX, StrataGetControlFileCtx)

_IRQL_requires_max_(PASSIVE_LEVEL) _Acquires_lock_(Vol->StateLock) STRATA_INLINE VOID
StrataLockVolumeState(_Inout_ PSTRATA_VOLUME_CTX Vol)
{
    (VOID) KeWaitForSingleObject(&Vol->StateLock, Executive, KernelMode, FALSE, NULL);
    _Analysis_assume_lock_acquired_(Vol->StateLock);
}

_IRQL_requires_max_(PASSIVE_LEVEL) _Requires_lock_held_(Vol->StateLock)
_Releases_lock_(Vol->StateLock) STRATA_INLINE VOID
StrataUnlockVolumeState(_Inout_ PSTRATA_VOLUME_CTX Vol)
{
    (VOID) KeReleaseMutex(&Vol->StateLock, FALSE);
    _Analysis_assume_lock_released_(Vol->StateLock);
}

_IRQL_requires_max_(PASSIVE_LEVEL) _Acquires_lock_(Vol->ReconcileLock) STRATA_INLINE VOID
StrataLockReconcile(_Inout_ PSTRATA_VOLUME_CTX Vol)
{
    (VOID) KeWaitForSingleObject(&Vol->ReconcileLock, Executive, KernelMode, FALSE, NULL);
    _Analysis_assume_lock_acquired_(Vol->ReconcileLock);
}

_IRQL_requires_max_(PASSIVE_LEVEL) _Requires_lock_held_(Vol->ReconcileLock)
_Releases_lock_(Vol->ReconcileLock) STRATA_INLINE VOID
StrataUnlockReconcile(_Inout_ PSTRATA_VOLUME_CTX Vol)
{
    (VOID) KeReleaseMutex(&Vol->ReconcileLock, FALSE);
    _Analysis_assume_lock_released_(Vol->ReconcileLock);
}

_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_INLINE BOOLEAN
StrataIsRemovableBusDescriptor(_In_ const STORAGE_DEVICE_DESCRIPTOR *Desc)
{
    return (Desc->BusType == BusTypeUsb || Desc->BusType == BusTypeSd ||
            Desc->BusType == BusType1394 || Desc->BusType == BusTypeAtapi ||
            (Desc->BusType == BusTypeMmc && Desc->RemovableMedia != FALSE))
               ? TRUE
               : FALSE;
}

/*
 * Model 1B CBT store requires a fixed, local, boot-safe disk: reject RemovableMedia and
 * non-local/virtual buses (guest-attached VHDX BusTypeFileBackedVirtual, BusTypeVirtual,
 * BusTypeiScsi, BusTypeNvmeof, USB/SD/1394/ATAPI/Unknown) while permitting soldered eMMC.
 */
_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_INLINE BOOLEAN
StrataStoreIsAllowedBusDescriptor(_In_ const STORAGE_DEVICE_DESCRIPTOR *Desc)
{
    if (Desc->RemovableMedia != FALSE) {
        return FALSE;
    }
    switch (Desc->BusType) {
    case BusTypeNvme:
    case BusTypeSata:
    case BusTypeScsi:
    case BusTypeSas:
    case BusTypeAta:
    case BusTypeRAID:
    case BusTypeFibre:
    case BusTypeSpaces:
    case BusTypeSCM:
    case BusTypeUfs:
    case BusTypeMmc:
        return TRUE;
    default:
        return FALSE;
    }
}

DRIVER_INITIALIZE DriverEntry;
DRIVER_REINITIALIZE StrataBootReinit;
EVT_WDF_DRIVER_DEVICE_ADD StrataEvtDeviceAdd;
EVT_WDF_DRIVER_UNLOAD StrataEvtDriverUnload;
EVT_WDF_DEVICE_SELF_MANAGED_IO_INIT StrataEvtSelfManagedIoInit;
EVT_WDF_DEVICE_SELF_MANAGED_IO_CLEANUP StrataEvtSelfManagedIoCleanup;
EVT_WDF_OBJECT_CONTEXT_DESTROY StrataEvtVolumeDestroy;
EVT_WDFDEVICE_WDM_IRP_PREPROCESS StrataPreprocessWrite;
EVT_WDFDEVICE_WDM_IRP_PREPROCESS StrataPreprocessDeviceControl;
EVT_WDF_WORKITEM StrataResizeWorkItem;
EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL StrataEvtControlIoDeviceControl;
EVT_WDF_FILE_CLEANUP StrataEvtControlFileCleanup;
EVT_WDF_DEVICE_SHUTDOWN_NOTIFICATION StrataEvtControlShutdown;

_IRQL_requires_(PASSIVE_LEVEL) VOID StrataGenerateRandomId(_Out_writes_bytes_all_(16) PUCHAR OutId);

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
StrataCreateControlDevice(_In_ WDFDRIVER Driver);

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS StrataResetBootStrikes(VOID);

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
StrataWriteStoreInvalidatedFlag(_In_ ULONG Value);

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
StrataWriteStorePartitionGuid(_In_reads_bytes_(16) const UCHAR Guid[16],
                              _In_ ULONG InvalidatedFlag);

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS StrataDeleteStoreParams(VOID);

_IRQL_requires_(PASSIVE_LEVEL) VOID StrataStoreInit(_In_ PDRIVER_OBJECT DriverObject,
                                                    _In_ WDFDEVICE ControlDevice);

_IRQL_requires_(PASSIVE_LEVEL) VOID StrataStoreUnload(VOID);

_IRQL_requires_(PASSIVE_LEVEL) VOID StrataStoreFillInfo(_Inout_ STRATA_DRIVER_INFO_OUT *Out);

_IRQL_requires_(PASSIVE_LEVEL) VOID StrataStoreTryMergeVolume(_Inout_ PSTRATA_VOLUME_CTX Vol);

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS StrataStoreOnCheckin(VOID);

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS StrataStoreSyncInvalidatedRegistry(VOID);

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
StrataStoreControl(_In_ const STRATA_STORE_CONTROL_IN *In);

_IRQL_requires_(PASSIVE_LEVEL) VOID StrataStoreHandleShutdown(VOID);

_Must_inspect_result_ _IRQL_requires_max_(DISPATCH_LEVEL)
BOOLEAN
StrataStoreNeedsPostShutdownInvalidate(VOID);

_Must_inspect_result_ _IRQL_requires_max_(DISPATCH_LEVEL)
BOOLEAN
StrataStoreIsShutdownInvalidated(VOID);

_IRQL_requires_(PASSIVE_LEVEL) VOID StrataStoreInvalidateForTeardown(VOID);

_Must_inspect_result_ _IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
StrataStoreInvalidateOrDeferIrp(_In_ WDFDEVICE Device, _Inout_ PIRP Irp);

_IRQL_requires_(PASSIVE_LEVEL) VOID StrataStoreFlushPostShutdownWorkItem(VOID);

_IRQL_requires_(PASSIVE_LEVEL) ULONG StrataSnapshotVolumeBatch(_Inout_ PULONG64 LastInstanceId,
                                                               _Out_writes_to_(MaxCount, return)
                                                               WDFDEVICE *OutDevices,
                                                               _In_ ULONG MaxCount);

_IRQL_requires_(PASSIVE_LEVEL) _Requires_lock_held_(Vol->StateLock) VOID
StrataDrainWritePath(_Inout_ PSTRATA_VOLUME_CTX Vol);

_IRQL_requires_(PASSIVE_LEVEL) VOID StrataReconcileVolumeSize(_Inout_ PSTRATA_VOLUME_CTX Vol);

_Must_inspect_result_ _IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
StrataAllocBitmapState(_In_ STRATA_U64 VolumeSizeBytes, _In_ STRATA_U32 InitialFlags,
                       _Outptr_ STRATA_BITMAP_STATE **OutState);

_IRQL_requires_max_(DISPATCH_LEVEL) VOID
StrataFreeBitmapState(_In_opt_ _Post_invalid_ STRATA_BITMAP_STATE *State);

#endif /* STRATA_DRIVER_H */
