/* SPDX-License-Identifier: CC0-1.0 */

/*
 * Kernel-mode Model 1B raw 16..64 MiB GPT partition CBT persistence and
 * LastChanceShutdown writer.
 *
 * Strict Microsoft Learn IoRegisterLastChanceShutdownNotification invariants:
 * - Zero PAGE/ALLOC_PRAGMA sections (all code and pool buffers are NonPagedNx).
 * - All shutdown staging/I/O buffers (64 KiB 4 KiB-aligned BounceBuffer, 4 KiB
 *   HeaderStage, 8 KiB DirStage, and ShutdownVols array) are preallocated at
 *   partition bind time; LastChanceShutdown performs ZERO heap allocations and
 *   ZERO file I/O (only direct synchronous IRP_MJ_WRITE + IRP_MJ_FLUSH_BUFFERS
 *   to the pre-referenced raw partition DEVICE_OBJECT).
 * - Lock order: g_Store.Lock (StoreLock) -> g_Global.VolumeListLock (briefly to
 *   snapshot WDFDEVICE references) or vol->StateLock. StoreLock is never nested
 *   with BootGuardLock or vol->ReconcileLock.
 */

#include "driver.h"

#define STRATA_STORE_IO_CHUNK (64u * 1024u)
#define STRATA_STORE_UNREGISTER_SLOTS 8u
#define STRATA_STORE_VOL_BATCH 32u

/*
 * Standard WDK PnP/storage interface GUIDs defined locally to avoid <initguid.h>
 * colliding with WDF/wdmsec header definitions across translation units.
 */
static const GUID kGuidDevInterfacePartition = {
    0x53f5630aL, 0xb6bf, 0x11d0, {0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b}};
static const GUID kGuidDeviceInterfaceArrival = {
    0xcb3a4004L, 0x46f0, 0x11d0, {0xb0, 0x8f, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3f}};
static const GUID kGuidTargetDeviceQueryRemove = {
    0xcb3a4006L, 0x46f0, 0x11d0, {0xb0, 0x8f, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3f}};
static const GUID kGuidTargetDeviceRemoveComplete = {
    0xcb3a4008L, 0x46f0, 0x11d0, {0xb0, 0x8f, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3f}};

typedef struct _STRATA_STORE_SHUTDOWN_VOL {
    WDFDEVICE Device;
    ULONG64 BitmapBytes;
    BOOLEAN AllZero;
} STRATA_STORE_SHUTDOWN_VOL, *PSTRATA_STORE_SHUTDOWN_VOL;

typedef struct _STRATA_STORE_CTX {
    KMUTEX Lock;
    PDRIVER_OBJECT DriverObject;
    WDFDEVICE ControlDevice;
    WDFWORKITEM ProbeWorkItem;
    WDFWORKITEM UnregisterTargetWorkItem;
    volatile LONG ProbePending;
    volatile LONG Unloading;
    PVOID InterfaceNotifyEntry;
    PVOID TargetNotifyEntry;
    PVOID UnregisterQueue[STRATA_STORE_UNREGISTER_SLOTS];
    ULONG UnregisterCount;
    PFILE_OBJECT TargetFileObject;
    PDEVICE_OBJECT TargetDeviceObject;
    ULONG64 PartitionBytes;
    ULONG64 SlotBytes;
    ULONG64 SlotSeq;
    LONG LastSlot;
    ULONG PersistedVolumes;
    NTSTATUS LastStatus;
    BOOLEAN Initialized;
    BOOLEAN Bound;
    BOOLEAN LoadedOnBoot;
    BOOLEAN BootLoadAttempted;
    PUCHAR BounceBuffer;
    STRATA_STORE_SLOT_HEADER *HeaderStage;
    PUCHAR DirStage;
    PSTRATA_STORE_SHUTDOWN_VOL ShutdownVols;
    STRATA_STORE_VOL_ENTRY PendingEntries[STRATA_STORE_MAX_VOLUMES];
    BOOLEAN PendingConsumed[STRATA_STORE_MAX_VOLUMES];
    ULONG PendingCount;
    PUCHAR PendingPayload;
    ULONG64 PendingPayloadBytes;
} STRATA_STORE_CTX;

static STRATA_STORE_CTX g_Store;

static EVT_WDF_WORKITEM StrataStoreProbeWorkItem;
static EVT_WDF_WORKITEM StrataStoreUnregisterWorkItem;
static DRIVER_NOTIFICATION_CALLBACK_ROUTINE StrataStoreInterfaceCallback;
static DRIVER_NOTIFICATION_CALLBACK_ROUTINE StrataStoreTargetChangeCallback;

_IRQL_requires_(PASSIVE_LEVEL) _Acquires_lock_(g_Store.Lock) STRATA_INLINE VOID
StrataLockStore(VOID)
{
    (VOID) KeWaitForSingleObject(&g_Store.Lock, Executive, KernelMode, FALSE, NULL);
    _Analysis_assume_lock_acquired_(g_Store.Lock);
}

_IRQL_requires_(PASSIVE_LEVEL) _Requires_lock_held_(g_Store.Lock)
_Releases_lock_(g_Store.Lock) STRATA_INLINE VOID
StrataUnlockStore(VOID)
{
    (VOID) KeReleaseMutex(&g_Store.Lock, FALSE);
    _Analysis_assume_lock_released_(g_Store.Lock);
}

_IRQL_requires_max_(DISPATCH_LEVEL) static BOOLEAN StrataGuidsMatch(_In_ const GUID *A,
                                                                    _In_ const GUID *B)
{
    return (RtlCompareMemory(A, B, sizeof(GUID)) == sizeof(GUID)) ? TRUE : FALSE;
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataStoreSendIoctlRaw(_In_ PDEVICE_OBJECT DevObj, _In_ PFILE_OBJECT FileObj, _In_ ULONG IoctlCode,
                        _In_reads_bytes_opt_(InLen) PVOID InBuf, _In_ ULONG InLen,
                        _Out_writes_bytes_all_(OutLen) PVOID OutBuf, _In_ ULONG OutLen,
                        _Out_ PULONG_PTR OutBytes)
{
    RtlZeroMemory(OutBuf, OutLen);
    *OutBytes = 0u;

    KEVENT event;
    KeInitializeEvent(&event, NotificationEvent, FALSE);
    IO_STATUS_BLOCK iosb = {0};

    PIRP irp = IoBuildDeviceIoControlRequest(IoctlCode, DevObj, InBuf, InLen, OutBuf, OutLen, FALSE,
                                             &event, &iosb);
    if (irp == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    PIO_STACK_LOCATION irpSp = IoGetNextIrpStackLocation(irp);
    irpSp->FileObject = FileObj;

    NTSTATUS status = IoCallDriver(DevObj, irp);
    if (status == STATUS_PENDING) {
        (VOID) KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
        status = iosb.Status;
    }
    *OutBytes = iosb.Information;
    return status;
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataStoreReadWriteRaw(_In_ PDEVICE_OBJECT DevObj, _In_ PFILE_OBJECT FileObj,
                        _In_ ULONG MajorFunction, _Inout_updates_bytes_(Length) PVOID Buffer,
                        _In_ ULONG Length, _In_ ULONG64 ByteOffset)
{
    if (Length == 0u || (Length & (STRATA_STORE_PAGE_SIZE - 1u)) != 0u ||
        (ByteOffset & ((ULONG64)STRATA_STORE_PAGE_SIZE - 1ULL)) != 0ULL) {
        return STATUS_INVALID_PARAMETER;
    }

    KEVENT event;
    KeInitializeEvent(&event, NotificationEvent, FALSE);
    IO_STATUS_BLOCK iosb = {0};
    LARGE_INTEGER offset;
    offset.QuadPart = (LONGLONG)ByteOffset;

    PIRP irp =
        IoBuildSynchronousFsdRequest(MajorFunction, DevObj, Buffer, Length, &offset, &event, &iosb);
    if (irp == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    PIO_STACK_LOCATION irpSp = IoGetNextIrpStackLocation(irp);
    irpSp->FileObject = FileObj;

    NTSTATUS status = IoCallDriver(DevObj, irp);
    if (status == STATUS_PENDING) {
        (VOID) KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
        status = iosb.Status;
    }
    if (NT_SUCCESS(status) && iosb.Information < (ULONG_PTR)Length) {
        return STATUS_DATA_ERROR;
    }
    return status;
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataStoreFlushRaw(_In_ PDEVICE_OBJECT DevObj, _In_ PFILE_OBJECT FileObj)
{
    KEVENT event;
    KeInitializeEvent(&event, NotificationEvent, FALSE);
    IO_STATUS_BLOCK iosb = {0};

    PIRP irp =
        IoBuildSynchronousFsdRequest(IRP_MJ_FLUSH_BUFFERS, DevObj, NULL, 0u, NULL, &event, &iosb);
    if (irp == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    PIO_STACK_LOCATION irpSp = IoGetNextIrpStackLocation(irp);
    irpSp->FileObject = FileObj;

    NTSTATUS status = IoCallDriver(DevObj, irp);
    if (status == STATUS_PENDING) {
        (VOID) KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
        status = iosb.Status;
    }
    return status;
}

_IRQL_requires_(PASSIVE_LEVEL) _Requires_lock_held_(g_Store.Lock) static VOID
StrataStoreFreePendingLocked(VOID)
{
    if (g_Store.PendingPayload != NULL) {
        ExFreePoolWithTag(g_Store.PendingPayload, STRATA_POOL_TAG);
        g_Store.PendingPayload = NULL;
    }
    g_Store.PendingPayloadBytes = 0ULL;
    g_Store.PendingCount = 0u;
    RtlZeroMemory(g_Store.PendingEntries, sizeof(g_Store.PendingEntries));
    RtlZeroMemory(g_Store.PendingConsumed, sizeof(g_Store.PendingConsumed));
}

_IRQL_requires_(PASSIVE_LEVEL) _Requires_lock_held_(g_Store.Lock) static VOID
StrataStoreFreeStageBuffersLocked(VOID)
{
    if (g_Store.BounceBuffer != NULL) {
        ExFreePoolWithTag(g_Store.BounceBuffer, STRATA_POOL_TAG);
        g_Store.BounceBuffer = NULL;
    }
    if (g_Store.HeaderStage != NULL) {
        ExFreePoolWithTag(g_Store.HeaderStage, STRATA_POOL_TAG);
        g_Store.HeaderStage = NULL;
    }
    if (g_Store.DirStage != NULL) {
        ExFreePoolWithTag(g_Store.DirStage, STRATA_POOL_TAG);
        g_Store.DirStage = NULL;
    }
    if (g_Store.ShutdownVols != NULL) {
        ExFreePoolWithTag(g_Store.ShutdownVols, STRATA_POOL_TAG);
        g_Store.ShutdownVols = NULL;
    }
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
_Requires_lock_held_(g_Store.Lock) static NTSTATUS
StrataStoreAllocStageBuffersLocked(VOID)
{
    if (g_Store.BounceBuffer == NULL) {
        g_Store.BounceBuffer = (PUCHAR)ExAllocatePool2(
            POOL_FLAG_NON_PAGED | POOL_FLAG_CACHE_ALIGNED, STRATA_STORE_IO_CHUNK, STRATA_POOL_TAG);
        if (g_Store.BounceBuffer == NULL) {
            StrataStoreFreeStageBuffersLocked();
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    if (g_Store.HeaderStage == NULL) {
        g_Store.HeaderStage = (STRATA_STORE_SLOT_HEADER *)ExAllocatePool2(
            POOL_FLAG_NON_PAGED | POOL_FLAG_CACHE_ALIGNED, STRATA_STORE_PAGE_SIZE, STRATA_POOL_TAG);
        if (g_Store.HeaderStage == NULL) {
            StrataStoreFreeStageBuffersLocked();
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    if (g_Store.DirStage == NULL) {
        g_Store.DirStage = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED | POOL_FLAG_CACHE_ALIGNED,
                                                   STRATA_STORE_MAX_DIR_BYTES, STRATA_POOL_TAG);
        if (g_Store.DirStage == NULL) {
            StrataStoreFreeStageBuffersLocked();
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    if (g_Store.ShutdownVols == NULL) {
        g_Store.ShutdownVols = (PSTRATA_STORE_SHUTDOWN_VOL)ExAllocatePool2(
            POOL_FLAG_NON_PAGED, STRATA_STORE_MAX_VOLUMES * sizeof(STRATA_STORE_SHUTDOWN_VOL),
            STRATA_POOL_TAG);
        if (g_Store.ShutdownVols == NULL) {
            StrataStoreFreeStageBuffersLocked();
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    return STATUS_SUCCESS;
}

_IRQL_requires_(PASSIVE_LEVEL) _Requires_lock_held_(g_Store.Lock) static BOOLEAN
StrataStoreQueueTargetUnregisterLocked(_In_opt_ PVOID NotifyEntry)
{
    if (NotifyEntry == NULL) {
        return FALSE;
    }
    if (g_Store.UnregisterCount < STRATA_STORE_UNREGISTER_SLOTS) {
        g_Store.UnregisterQueue[g_Store.UnregisterCount++] = NotifyEntry;
        return TRUE;
    }
    return FALSE;
}

_IRQL_requires_(PASSIVE_LEVEL) static VOID StrataStoreDrainUnregisterQueue(VOID)
{
    for (;;) {
        PVOID entry = NULL;
        StrataLockStore();
        if (g_Store.UnregisterCount > 0u) {
            entry = g_Store.UnregisterQueue[--g_Store.UnregisterCount];
            g_Store.UnregisterQueue[g_Store.UnregisterCount] = NULL;
        }
        StrataUnlockStore();

        if (entry == NULL) {
            break;
        }
        (VOID) IoUnregisterPlugPlayNotificationEx(entry);
    }
}

_Use_decl_annotations_ static VOID StrataStoreUnregisterWorkItem(WDFWORKITEM WorkItem)
{
    UNREFERENCED_PARAMETER(WorkItem);
    StrataStoreDrainUnregisterQueue();
}

_IRQL_requires_(PASSIVE_LEVEL) _Requires_lock_held_(g_Store.Lock) static VOID
StrataStoreUnbindLocked(_In_ BOOLEAN DeferTargetUnregister, _Out_ PVOID *OutTargetNotify)
{
    *OutTargetNotify = NULL;
    g_Store.Bound = FALSE;
    g_Store.PartitionBytes = 0ULL;
    g_Store.SlotBytes = 0ULL;

    PVOID targetNotify = g_Store.TargetNotifyEntry;
    g_Store.TargetNotifyEntry = NULL;
    if (targetNotify != NULL) {
        if (DeferTargetUnregister) {
            (VOID) StrataStoreQueueTargetUnregisterLocked(targetNotify);
        } else {
            *OutTargetNotify = targetNotify;
        }
    }

    if (g_Store.TargetFileObject != NULL) {
        ObDereferenceObject(g_Store.TargetFileObject);
        g_Store.TargetFileObject = NULL;
    }
    g_Store.TargetDeviceObject = NULL;

    StrataStoreFreePendingLocked();
    StrataStoreFreeStageBuffersLocked();
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
_Requires_lock_held_(g_Store.Lock) static NTSTATUS
StrataStoreInvalidateSlotLocked(_In_ LONG SlotIndex, _In_ ULONG64 SlotSeq,
                                _In_reads_bytes_(16) const UCHAR StoreGuid[16])
{
    if (!g_Store.Bound || g_Store.TargetDeviceObject == NULL || g_Store.TargetFileObject == NULL ||
        g_Store.HeaderStage == NULL || (SlotIndex != 0 && SlotIndex != 1)) {
        return STATUS_DEVICE_NOT_READY;
    }

    StrataStoreBuildConsumedHeader(g_Store.HeaderStage, SlotSeq, StoreGuid);
    ULONG64 off = (SlotIndex == 0) ? 0ULL : g_Store.SlotBytes;
    NTSTATUS status =
        StrataStoreReadWriteRaw(g_Store.TargetDeviceObject, g_Store.TargetFileObject, IRP_MJ_WRITE,
                                g_Store.HeaderStage, STRATA_STORE_PAGE_SIZE, off);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    return StrataStoreFlushRaw(g_Store.TargetDeviceObject, g_Store.TargetFileObject);
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
_Requires_lock_held_(g_Store.Lock) static NTSTATUS
StrataStoreInvalidateBothSlotsLocked(_In_ ULONG64 SlotSeq,
                                     _In_reads_bytes_(16) const UCHAR StoreGuid[16])
{
    if (!g_Store.Bound || g_Store.TargetDeviceObject == NULL || g_Store.TargetFileObject == NULL ||
        g_Store.HeaderStage == NULL) {
        return STATUS_DEVICE_NOT_READY;
    }

    StrataStoreBuildConsumedHeader(g_Store.HeaderStage, SlotSeq, StoreGuid);
    NTSTATUS status =
        StrataStoreReadWriteRaw(g_Store.TargetDeviceObject, g_Store.TargetFileObject, IRP_MJ_WRITE,
                                g_Store.HeaderStage, STRATA_STORE_PAGE_SIZE, 0ULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status =
        StrataStoreReadWriteRaw(g_Store.TargetDeviceObject, g_Store.TargetFileObject, IRP_MJ_WRITE,
                                g_Store.HeaderStage, STRATA_STORE_PAGE_SIZE, g_Store.SlotBytes);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    return StrataStoreFlushRaw(g_Store.TargetDeviceObject, g_Store.TargetFileObject);
}

_IRQL_requires_(PASSIVE_LEVEL) _Requires_lock_held_(g_Store.Lock) static BOOLEAN
StrataStoreAllPendingConsumedLocked(VOID)
{
    for (ULONG i = 0u; i < g_Store.PendingCount; i++) {
        if (!g_Store.PendingConsumed[i]) {
            return FALSE;
        }
    }
    return TRUE;
}

_IRQL_requires_(PASSIVE_LEVEL) _Requires_lock_held_(g_Store.Lock) static VOID
StrataStoreTryMergeVolumeLocked(_Inout_ PSTRATA_VOLUME_CTX Vol)
{
    if (g_Store.PendingCount == 0u || !Vol->HasGptPartitionGuid) {
        return;
    }

    ULONG matchIdx = g_Store.PendingCount;
    for (ULONG i = 0u; i < g_Store.PendingCount; i++) {
        if (!g_Store.PendingConsumed[i] &&
            StrataStoreGuidEquals(g_Store.PendingEntries[i].GptPartitionGuid,
                                  Vol->GptPartitionGuid)) {
            matchIdx = i;
            break;
        }
    }
    if (matchIdx == g_Store.PendingCount) {
        return;
    }

    const STRATA_STORE_VOL_ENTRY *entry = &g_Store.PendingEntries[matchIdx];
    BOOLEAN allZero = ((entry->Flags & STRATA_STORE_VOL_ALL_ZERO) != 0u) ? TRUE : FALSE;
    const STRATA_U8 *bitmapPtr = NULL;
    if (!allZero) {
        if (g_Store.PendingPayload == NULL || entry->BitmapOffset > g_Store.PendingPayloadBytes ||
            entry->BitmapBytes > (g_Store.PendingPayloadBytes - entry->BitmapOffset)) {
            g_Store.PendingConsumed[matchIdx] = TRUE;
            return;
        }
        bitmapPtr = g_Store.PendingPayload + entry->BitmapOffset;
    }

    BOOLEAN merged = FALSE;
    StrataLockVolumeState(Vol);
    STRATA_BITMAP_STATE *state = (STRATA_BITMAP_STATE *)ReadPointerAcquire(&Vol->ActiveState);
    if (state != NULL && ReadAcquire(&Vol->Suppressed) == 0 &&
        state->VolumeSizeBytes == entry->VolumeSizeBytes &&
        StrataCbtMergePersisted(state, entry->BlockCount, entry->CurrentEpochId, bitmapPtr,
                                entry->BitmapBytes, allZero ? STRATA_TRUE : STRATA_FALSE)) {
        RtlCopyMemory(Vol->ContinuityId, entry->ContinuityId, sizeof(Vol->ContinuityId));
        Vol->PersistedOnBoot = TRUE;
        merged = TRUE;
    }
    StrataUnlockVolumeState(Vol);

    g_Store.PendingConsumed[matchIdx] = TRUE;
    if (merged) {
        g_Store.PersistedVolumes++;
        g_Store.LoadedOnBoot = TRUE;
    }
    if (StrataStoreAllPendingConsumedLocked()) {
        StrataStoreFreePendingLocked();
    }
}

_IRQL_requires_(PASSIVE_LEVEL) _Requires_lock_held_(g_Store.Lock) static VOID
StrataStoreMergeAttachedVolumesLocked(VOID)
{
    ULONG64 lastId = 0ULL;
    for (;;) {
        WDFDEVICE batch[STRATA_STORE_VOL_BATCH];
        ULONG count = 0u;

        WdfWaitLockAcquire(g_Global.VolumeListLock, NULL);
        for (PLIST_ENTRY e = g_Global.VolumeList.Flink; e != &g_Global.VolumeList; e = e->Flink) {
            PSTRATA_VOLUME_CTX v = CONTAINING_RECORD(e, STRATA_VOLUME_CTX, ListEntry);
            if (v->InstanceId > lastId) {
                WdfObjectReference(v->Device);
                batch[count++] = v->Device;
                lastId = v->InstanceId;
                if (count == RTL_NUMBER_OF(batch)) {
                    break;
                }
            }
        }
        WdfWaitLockRelease(g_Global.VolumeListLock);
        if (count == 0u) {
            break;
        }

        for (ULONG i = 0u; i < count; i++) {
            StrataStoreTryMergeVolumeLocked(StrataGetVolumeCtx(batch[i]));
            WdfObjectDereference(batch[i]);
        }
    }
}

_IRQL_requires_(PASSIVE_LEVEL) _Requires_lock_held_(g_Store.Lock) static VOID
StrataStoreReadHeadersAndLoadLocked(_In_ BOOLEAN AllowBootLoad)
{
    if (!g_Store.Bound || g_Store.TargetDeviceObject == NULL || g_Store.TargetFileObject == NULL ||
        g_Store.BounceBuffer == NULL || g_Store.HeaderStage == NULL || g_Store.DirStage == NULL) {
        return;
    }

    STRATA_STORE_SLOT_HEADER hdrA;
    STRATA_STORE_SLOT_HEADER hdrB;
    RtlZeroMemory(&hdrA, sizeof(hdrA));
    RtlZeroMemory(&hdrB, sizeof(hdrB));

    NTSTATUS stA =
        StrataStoreReadWriteRaw(g_Store.TargetDeviceObject, g_Store.TargetFileObject, IRP_MJ_READ,
                                g_Store.HeaderStage, STRATA_STORE_PAGE_SIZE, 0ULL);
    if (NT_SUCCESS(stA)) {
        RtlCopyMemory(&hdrA, g_Store.HeaderStage, sizeof(hdrA));
    }
    NTSTATUS stB =
        StrataStoreReadWriteRaw(g_Store.TargetDeviceObject, g_Store.TargetFileObject, IRP_MJ_READ,
                                g_Store.HeaderStage, STRATA_STORE_PAGE_SIZE, g_Store.SlotBytes);
    if (NT_SUCCESS(stB)) {
        RtlCopyMemory(&hdrB, g_Store.HeaderStage, sizeof(hdrB));
    }
    if (!NT_SUCCESS(stA) && !NT_SUCCESS(stB)) {
        g_Store.LastStatus = stA;
        return;
    }

    STRATA_I32 loadSlot = -1;
    STRATA_I32 lastSlot = -1;
    STRATA_U64 maxSeq = 0ULL;
    StrataStoreSelectSlot(&hdrA, &hdrB, g_Global.StorePartitionGuid, g_Store.SlotBytes, &loadSlot,
                          &lastSlot, &maxSeq);
    g_Store.SlotSeq = maxSeq;
    g_Store.LastSlot = lastSlot;

    if (!AllowBootLoad || g_Store.BootLoadAttempted) {
        g_Store.LastStatus = STATUS_SUCCESS;
        return;
    }
    g_Store.BootLoadAttempted = TRUE;

    /*
     * Passthrough round-trip guard: a previous boot ran with tracking disabled/tripped, so
     * invalidate BOTH A/B slot headers + flush and fail closed to Model 1A before clearing flag.
     */
    if (g_Global.StoreInvalidatedByPassthrough) {
        NTSTATUS invStatus =
            StrataStoreInvalidateBothSlotsLocked(maxSeq, g_Global.StorePartitionGuid);
        g_Store.LastStatus = invStatus;
        if (NT_SUCCESS(invStatus)) {
            g_Global.StoreInvalidatedByPassthrough = FALSE;
            if (!NT_SUCCESS(StrataWriteStoreInvalidatedFlag(0u))) {
                WriteRelease(&g_Global.StoreClearInvalidatedRegPending, 1);
            }
        }
        return;
    }

    if (loadSlot < 0) {
        g_Store.LastStatus = STATUS_SUCCESS;
        return;
    }

    const STRATA_STORE_SLOT_HEADER *winHdr = (loadSlot == 0) ? &hdrA : &hdrB;
    ULONG64 slotBase = (loadSlot == 0) ? 0ULL : g_Store.SlotBytes;

    if (winHdr->VolumeCount == 0u) {
        g_Store.LastStatus =
            StrataStoreInvalidateSlotLocked(loadSlot, winHdr->SlotSeq, g_Global.StorePartitionGuid);
        return;
    }

    /* Read and hash Directory[0..DirectoryBytes] and Payload[0..PayloadBytes]. */
    NTSTATUS status = StrataStoreReadWriteRaw(
        g_Store.TargetDeviceObject, g_Store.TargetFileObject, IRP_MJ_READ, g_Store.DirStage,
        (ULONG)winHdr->DirectoryBytes, slotBase + STRATA_STORE_PAGE_SIZE);
    if (!NT_SUCCESS(status)) {
        g_Store.LastStatus = status;
        return;
    }

    PUCHAR payloadBuf = NULL;
    if (winHdr->PayloadBytes > 0ULL) {
        payloadBuf = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, (SIZE_T)winHdr->PayloadBytes,
                                             STRATA_POOL_TAG);
        if (payloadBuf == NULL) {
            g_Store.LastStatus = STATUS_INSUFFICIENT_RESOURCES;
            return;
        }

        ULONG64 payloadBase = slotBase + STRATA_STORE_PAGE_SIZE + winHdr->DirectoryBytes;
        ULONG64 off = 0ULL;
        while (off < winHdr->PayloadBytes) {
            ULONG64 rem = winHdr->PayloadBytes - off;
            ULONG chunk =
                (rem < (ULONG64)STRATA_STORE_IO_CHUNK) ? (ULONG)rem : STRATA_STORE_IO_CHUNK;
            status = StrataStoreReadWriteRaw(g_Store.TargetDeviceObject, g_Store.TargetFileObject,
                                             IRP_MJ_READ, g_Store.BounceBuffer, chunk,
                                             payloadBase + off);
            if (!NT_SUCCESS(status)) {
                ExFreePoolWithTag(payloadBuf, STRATA_POOL_TAG);
                g_Store.LastStatus = status;
                return;
            }
            RtlCopyMemory(payloadBuf + off, g_Store.BounceBuffer, chunk);
            off += chunk;
        }
    }

    if (!StrataStoreVerifyBodySha256(g_Store.DirStage, winHdr->DirectoryBytes, payloadBuf,
                                     winHdr->PayloadBytes, winHdr->PayloadSha256)) {
        if (payloadBuf != NULL) {
            ExFreePoolWithTag(payloadBuf, STRATA_POOL_TAG);
        }
        g_Store.LastStatus = STATUS_DATA_ERROR;
        return;
    }

    STRATA_STORE_VOL_ENTRY parsed[STRATA_STORE_MAX_VOLUMES];
    RtlZeroMemory(parsed, sizeof(parsed));
    if (!StrataStoreValidateDirectory(g_Store.DirStage, winHdr->DirectoryBytes, winHdr->VolumeCount,
                                      winHdr->PayloadBytes, parsed)) {
        if (payloadBuf != NULL) {
            ExFreePoolWithTag(payloadBuf, STRATA_POOL_TAG);
        }
        g_Store.LastStatus = STATUS_DATA_ERROR;
        return;
    }

    /*
     * MANDATORY FAIL-CLOSED BARRIER: synchronously overwrite the active slot header to CONSUMED
     * and flush media BEFORE clearing RESYNC_REQUIRED on any volume. If invalidation fails, abort
     * load completely so every volume stays on Model 1A resync.
     */
    status =
        StrataStoreInvalidateSlotLocked(loadSlot, winHdr->SlotSeq, g_Global.StorePartitionGuid);
    if (!NT_SUCCESS(status)) {
        if (payloadBuf != NULL) {
            ExFreePoolWithTag(payloadBuf, STRATA_POOL_TAG);
        }
        g_Store.LastStatus = status;
        return;
    }

    StrataStoreFreePendingLocked();
    RtlCopyMemory(g_Store.PendingEntries, parsed,
                  (SIZE_T)winHdr->VolumeCount * sizeof(STRATA_STORE_VOL_ENTRY));
    g_Store.PendingCount = winHdr->VolumeCount;
    g_Store.PendingPayload = payloadBuf;
    g_Store.PendingPayloadBytes = winHdr->PayloadBytes;
    g_Store.LastStatus = STATUS_SUCCESS;

    StrataStoreMergeAttachedVolumesLocked();
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS StrataStoreOpenAndVerify(
    _In_ PCUNICODE_STRING SymLink, _In_reads_bytes_(16) const UCHAR ExpectedGuid[16],
    _Outptr_ PFILE_OBJECT *OutFileObject, _Outptr_ PDEVICE_OBJECT *OutDeviceObject,
    _Out_ PULONG64 OutPartitionBytes, _Out_ PULONG64 OutSlotBytes)
{
    static const UCHAR kStoreTypeGuid[16] = STRATA_CBT_STORE_TYPE_GUID_BYTES;

    *OutFileObject = NULL;
    *OutDeviceObject = NULL;
    *OutPartitionBytes = 0ULL;
    *OutSlotBytes = 0ULL;

    OBJECT_ATTRIBUTES objAttr;
    InitializeObjectAttributes(&objAttr, (PUNICODE_STRING)SymLink,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    HANDLE hFile = NULL;
    IO_STATUS_BLOCK iosb = {0};
    NTSTATUS status = ZwOpenFile(&hFile, FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE, &objAttr,
                                 &iosb, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
                                     FILE_NO_INTERMEDIATE_BUFFERING);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    PFILE_OBJECT fileObj = NULL;
    status = ObReferenceObjectByHandle(hFile, FILE_READ_DATA | FILE_WRITE_DATA, *IoFileObjectType,
                                       KernelMode, (PVOID *)&fileObj, NULL);
    (VOID) ZwClose(hFile);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    PDEVICE_OBJECT devObj = IoGetRelatedDeviceObject(fileObj);
    if (devObj == NULL) {
        ObDereferenceObject(fileObj);
        return STATUS_NO_SUCH_DEVICE;
    }

    PARTITION_INFORMATION_EX partInfo = {0};
    ULONG_PTR bytes = 0u;
    status = StrataStoreSendIoctlRaw(devObj, fileObj, IOCTL_DISK_GET_PARTITION_INFO_EX, NULL, 0u,
                                     &partInfo, sizeof(partInfo), &bytes);
    if (!NT_SUCCESS(status) || bytes < sizeof(partInfo) ||
        partInfo.PartitionStyle != PARTITION_STYLE_GPT ||
        RtlCompareMemory(&partInfo.Gpt.PartitionType, kStoreTypeGuid, sizeof(kStoreTypeGuid)) !=
            sizeof(kStoreTypeGuid) ||
        RtlCompareMemory(&partInfo.Gpt.PartitionId, ExpectedGuid, 16u) != 16u) {
        ObDereferenceObject(fileObj);
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    GET_LENGTH_INFORMATION lenInfo = {0};
    status = StrataStoreSendIoctlRaw(devObj, fileObj, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0u,
                                     &lenInfo, sizeof(lenInfo), &bytes);
    ULONG64 slotBytes = 0ULL;
    if (!NT_SUCCESS(status) || bytes < sizeof(lenInfo) || lenInfo.Length.QuadPart <= 0 ||
        !StrataStoreComputeGeometry((ULONG64)lenInfo.Length.QuadPart, &slotBytes)) {
        ObDereferenceObject(fileObj);
        return STATUS_INVALID_PARAMETER;
    }

    STORAGE_PROPERTY_QUERY propQuery = {0};
    propQuery.PropertyId = StorageDeviceProperty;
    propQuery.QueryType = PropertyStandardQuery;
    STORAGE_DEVICE_DESCRIPTOR devDesc = {0};
    status = StrataStoreSendIoctlRaw(devObj, fileObj, IOCTL_STORAGE_QUERY_PROPERTY, &propQuery,
                                     sizeof(propQuery), &devDesc, sizeof(devDesc), &bytes);
    if ((!NT_SUCCESS(status) && status != STATUS_BUFFER_OVERFLOW) ||
        bytes < RTL_SIZEOF_THROUGH_FIELD(STORAGE_DEVICE_DESCRIPTOR, BusType) ||
        devDesc.BusType == BusTypeUsb || devDesc.BusType == BusTypeSd ||
        devDesc.BusType == BusType1394 || devDesc.BusType == BusTypeAtapi ||
        (devDesc.BusType == BusTypeMmc && devDesc.RemovableMedia != FALSE)) {
        ObDereferenceObject(fileObj);
        return STATUS_ACCESS_DENIED;
    }

    *OutFileObject = fileObj;
    *OutDeviceObject = devObj;
    *OutPartitionBytes = (ULONG64)lenInfo.Length.QuadPart;
    *OutSlotBytes = slotBytes;
    return STATUS_SUCCESS;
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
_Requires_lock_held_(g_Store.Lock) static NTSTATUS
StrataStoreScanAndBindLocked(_In_reads_bytes_(16) const UCHAR TargetGuid[16],
                             _In_ BOOLEAN AllowBootLoad)
{
    if (g_Global.PassthroughMode || ReadAcquire(&g_Store.Unloading) != 0) {
        return STATUS_DEVICE_NOT_READY;
    }
    if (g_Store.Bound) {
        return STATUS_SUCCESS;
    }

    PWSTR symList = NULL;
    NTSTATUS status = IoGetDeviceInterfaces(&kGuidDevInterfacePartition, NULL, 0u, &symList);
    if (!NT_SUCCESS(status) || symList == NULL) {
        return NT_SUCCESS(status) ? STATUS_OBJECT_NAME_NOT_FOUND : status;
    }

    PFILE_OBJECT matchedFile = NULL;
    PDEVICE_OBJECT matchedDev = NULL;
    ULONG64 partBytes = 0ULL;
    ULONG64 slotBytes = 0ULL;
    NTSTATUS findStatus = STATUS_OBJECT_NAME_NOT_FOUND;

    for (PWSTR cur = symList; *cur != L'\0'; cur += wcslen(cur) + 1u) {
        UNICODE_STRING sym;
        RtlInitUnicodeString(&sym, cur);
        NTSTATUS st = StrataStoreOpenAndVerify(&sym, TargetGuid, &matchedFile, &matchedDev,
                                               &partBytes, &slotBytes);
        if (NT_SUCCESS(st)) {
            findStatus = STATUS_SUCCESS;
            break;
        }
        if (st == STATUS_INVALID_PARAMETER || st == STATUS_ACCESS_DENIED) {
            findStatus = st;
        }
    }
    ExFreePool(symList);

    if (!NT_SUCCESS(findStatus) || matchedFile == NULL || matchedDev == NULL) {
        return findStatus;
    }

    status = StrataStoreAllocStageBuffersLocked();
    if (!NT_SUCCESS(status)) {
        ObDereferenceObject(matchedFile);
        return status;
    }

    PVOID targetNotify = NULL;
    status = IoRegisterPlugPlayNotification(EventCategoryTargetDeviceChange, 0u, matchedFile,
                                            g_Store.DriverObject, StrataStoreTargetChangeCallback,
                                            matchedFile, &targetNotify);
    if (!NT_SUCCESS(status)) {
        StrataStoreFreeStageBuffersLocked();
        ObDereferenceObject(matchedFile);
        return status;
    }

    g_Store.TargetFileObject = matchedFile;
    g_Store.TargetDeviceObject = matchedDev;
    g_Store.TargetNotifyEntry = targetNotify;
    g_Store.PartitionBytes = partBytes;
    g_Store.SlotBytes = slotBytes;
    g_Store.Bound = TRUE;

    StrataStoreReadHeadersAndLoadLocked(AllowBootLoad);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_ static VOID StrataStoreProbeWorkItem(WDFWORKITEM WorkItem)
{
    UNREFERENCED_PARAMETER(WorkItem);
    InterlockedExchange(&g_Store.ProbePending, 0);

    if (g_Global.PassthroughMode || ReadAcquire(&g_Store.Unloading) != 0) {
        return;
    }

    StrataLockStore();
    if (g_Global.StoreConfigured && !g_Store.Bound && ReadAcquire(&g_Store.Unloading) == 0) {
        NTSTATUS st = StrataStoreScanAndBindLocked(g_Global.StorePartitionGuid, TRUE);
        if (!NT_SUCCESS(st) && st != STATUS_OBJECT_NAME_NOT_FOUND) {
            g_Store.LastStatus = st;
        }
    }
    StrataUnlockStore();
}

_Use_decl_annotations_ static NTSTATUS StrataStoreInterfaceCallback(PVOID NotificationStructure,
                                                                    PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);
    if (NotificationStructure == NULL || g_Global.PassthroughMode ||
        ReadAcquire(&g_Store.Unloading) != 0) {
        return STATUS_SUCCESS;
    }

    const DEVICE_INTERFACE_CHANGE_NOTIFICATION *note =
        (const DEVICE_INTERFACE_CHANGE_NOTIFICATION *)NotificationStructure;
    if (StrataGuidsMatch(&note->Event, &kGuidDeviceInterfaceArrival) &&
        g_Store.ProbeWorkItem != NULL && InterlockedExchange(&g_Store.ProbePending, 1) == 0) {
        WdfWorkItemEnqueue(g_Store.ProbeWorkItem);
    }
    return STATUS_SUCCESS;
}

_Use_decl_annotations_ static NTSTATUS StrataStoreTargetChangeCallback(PVOID NotificationStructure,
                                                                       PVOID Context)
{
    if (NotificationStructure == NULL) {
        return STATUS_SUCCESS;
    }

    const TARGET_DEVICE_REMOVAL_NOTIFICATION *note =
        (const TARGET_DEVICE_REMOVAL_NOTIFICATION *)NotificationStructure;
    if (!StrataGuidsMatch(&note->Event, &kGuidTargetDeviceQueryRemove) &&
        !StrataGuidsMatch(&note->Event, &kGuidTargetDeviceRemoveComplete)) {
        return STATUS_SUCCESS;
    }

    BOOLEAN enqueueUnreg = FALSE;
    StrataLockStore();
    if (g_Store.Bound && g_Store.TargetFileObject == (PFILE_OBJECT)Context) {
        /*
         * Release TargetFileObject synchronously before returning from QUERY_REMOVE so PnP removal
         * succeeds cleanly, and defer IoUnregisterPlugPlayNotificationEx to a work item to avoid
         * PnP callback self-deadlock.
         */
        PVOID unusedNotify = NULL;
        StrataStoreUnbindLocked(TRUE, &unusedNotify);
        enqueueUnreg = TRUE;
    }
    StrataUnlockStore();

    if (enqueueUnreg && g_Store.UnregisterTargetWorkItem != NULL) {
        WdfWorkItemEnqueue(g_Store.UnregisterTargetWorkItem);
    }
    return STATUS_SUCCESS;
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
_Requires_lock_held_(g_Store.Lock) static NTSTATUS
StrataStoreEnsureInterfaceNotifyLocked(VOID)
{
    if (g_Store.InterfaceNotifyEntry != NULL || g_Global.PassthroughMode ||
        ReadAcquire(&g_Store.Unloading) != 0) {
        return STATUS_SUCCESS;
    }

    return IoRegisterPlugPlayNotification(
        EventCategoryDeviceInterfaceChange, PNPNOTIFY_DEVICE_INTERFACE_INCLUDE_EXISTING_INTERFACES,
        (PVOID)&kGuidDevInterfacePartition, g_Store.DriverObject, StrataStoreInterfaceCallback,
        NULL, &g_Store.InterfaceNotifyEntry);
}

_Use_decl_annotations_ NTSTATUS StrataStoreInit(PDRIVER_OBJECT DriverObject,
                                                WDFDEVICE ControlDevice)
{
    RtlZeroMemory(&g_Store, sizeof(g_Store));
    KeInitializeMutex(&g_Store.Lock, 0u);
    g_Store.DriverObject = DriverObject;
    g_Store.ControlDevice = ControlDevice;
    g_Store.LastSlot = -1;
    g_Store.LastStatus = STATUS_SUCCESS;

    WDF_WORKITEM_CONFIG wiCfg;
    WDF_OBJECT_ATTRIBUTES wiAttrs;

    WDF_WORKITEM_CONFIG_INIT(&wiCfg, StrataStoreProbeWorkItem);
    wiCfg.AutomaticSerialization = FALSE;
    WDF_OBJECT_ATTRIBUTES_INIT(&wiAttrs);
    wiAttrs.ParentObject = ControlDevice;
    NTSTATUS status = WdfWorkItemCreate(&wiCfg, &wiAttrs, &g_Store.ProbeWorkItem);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_WORKITEM_CONFIG_INIT(&wiCfg, StrataStoreUnregisterWorkItem);
    wiCfg.AutomaticSerialization = FALSE;
    WDF_OBJECT_ATTRIBUTES_INIT(&wiAttrs);
    wiAttrs.ParentObject = ControlDevice;
    status = WdfWorkItemCreate(&wiCfg, &wiAttrs, &g_Store.UnregisterTargetWorkItem);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    g_Store.Initialized = TRUE;

    /* Zero raw disk I/O or PnP partition binding while in passthrough mode. */
    if (!g_Global.PassthroughMode && g_Global.StoreConfigured) {
        StrataLockStore();
        status = StrataStoreEnsureInterfaceNotifyLocked();
        if (!NT_SUCCESS(status)) {
            g_Store.LastStatus = status;
        }
        StrataUnlockStore();
    }
    return STATUS_SUCCESS;
}

_Use_decl_annotations_ VOID StrataStoreUnload(VOID)
{
    if (!g_Store.Initialized) {
        return;
    }

    WriteRelease(&g_Store.Unloading, 1);

    PVOID ifaceNotify = NULL;
    StrataLockStore();
    ifaceNotify = g_Store.InterfaceNotifyEntry;
    g_Store.InterfaceNotifyEntry = NULL;
    StrataUnlockStore();

    if (ifaceNotify != NULL) {
        (VOID) IoUnregisterPlugPlayNotificationEx(ifaceNotify);
    }
    if (g_Store.ProbeWorkItem != NULL) {
        WdfWorkItemFlush(g_Store.ProbeWorkItem);
    }

    PVOID targetNotify = NULL;
    StrataLockStore();
    StrataStoreUnbindLocked(FALSE, &targetNotify);
    StrataUnlockStore();

    if (targetNotify != NULL) {
        (VOID) IoUnregisterPlugPlayNotificationEx(targetNotify);
    }
    if (g_Store.UnregisterTargetWorkItem != NULL) {
        WdfWorkItemFlush(g_Store.UnregisterTargetWorkItem);
    }
    StrataStoreDrainUnregisterQueue();
}

_Use_decl_annotations_ VOID StrataStoreFillInfo(STRATA_DRIVER_INFO_OUT *Out)
{
    if (!g_Store.Initialized) {
        if (g_Global.StoreConfigured) {
            Out->DriverFlags |= STRATA_DRV_FLAG_STORE_CONFIGURED;
            RtlCopyMemory(Out->StorePartitionGuid, g_Global.StorePartitionGuid,
                          sizeof(Out->StorePartitionGuid));
        }
        return;
    }

    StrataLockStore();
    if (g_Global.StoreConfigured) {
        Out->DriverFlags |= STRATA_DRV_FLAG_STORE_CONFIGURED;
        RtlCopyMemory(Out->StorePartitionGuid, g_Global.StorePartitionGuid,
                      sizeof(Out->StorePartitionGuid));
    }
    if (g_Store.Bound) {
        Out->DriverFlags |= STRATA_DRV_FLAG_STORE_BOUND;
    }
    if (g_Store.LoadedOnBoot) {
        Out->DriverFlags |= STRATA_DRV_FLAG_STORE_LOADED_BOOT;
    }
    Out->StoreSlotSeq = g_Store.SlotSeq;
    Out->StorePersistedVolumes = g_Store.PersistedVolumes;
    Out->StoreLastStatus = (STRATA_U32)g_Store.LastStatus;
    StrataUnlockStore();
}

_Use_decl_annotations_ VOID StrataStoreTryMergeVolume(PSTRATA_VOLUME_CTX Vol)
{
    if (!g_Store.Initialized || g_Global.PassthroughMode || !Vol->HasGptPartitionGuid) {
        return;
    }

    StrataLockStore();
    StrataStoreTryMergeVolumeLocked(Vol);
    StrataUnlockStore();
}

_Use_decl_annotations_ VOID StrataStoreOnCheckin(VOID)
{
    if (!g_Store.Initialized || g_Global.PassthroughMode) {
        return;
    }

    StrataLockStore();
    if (g_Global.StoreConfigured && !g_Store.Bound) {
        NTSTATUS st = StrataStoreScanAndBindLocked(g_Global.StorePartitionGuid, TRUE);
        if (!NT_SUCCESS(st) && st != STATUS_OBJECT_NAME_NOT_FOUND) {
            g_Store.LastStatus = st;
        }
    }
    /* Discard any unconsumed boot-time entries once strata-svc has started. */
    StrataStoreFreePendingLocked();
    StrataUnlockStore();
}

_Use_decl_annotations_ NTSTATUS StrataStoreControl(const STRATA_STORE_CONTROL_IN *In)
{
    if (!g_Store.Initialized) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    if (In->AbiVersion != STRATA_CBT_ABI_VERSION) {
        return STATUS_REVISION_MISMATCH;
    }
    if (In->Reserved0 != 0u) {
        return STATUS_INVALID_PARAMETER;
    }

    NTSTATUS status = STATUS_INVALID_PARAMETER;
    PVOID oldTargetNotify = NULL;

    switch (In->Action) {
    case STRATA_STORE_ACTION_CONFIGURE: {
        if (StrataStoreGuidIsZero(In->StorePartitionGuid)) {
            return STATUS_INVALID_PARAMETER;
        }

        StrataLockStore();
        if (g_Global.PassthroughMode) {
            /* Zero raw disk I/O in passthrough; next tracking boot invalidates & binds cleanly. */
            status = StrataWriteStorePartitionGuid(In->StorePartitionGuid);
            if (NT_SUCCESS(status)) {
                status = StrataWriteStoreInvalidatedFlag(1u);
            }
            if (NT_SUCCESS(status)) {
                RtlCopyMemory(g_Global.StorePartitionGuid, In->StorePartitionGuid, 16u);
                g_Global.StoreConfigured = TRUE;
                g_Global.StoreInvalidatedByPassthrough = TRUE;
                g_Store.LastStatus = STATUS_SUCCESS;
            }
            StrataUnlockStore();
            return status;
        }

        if (g_Store.Bound) {
            StrataStoreUnbindLocked(FALSE, &oldTargetNotify);
        }
        RtlCopyMemory(g_Global.StorePartitionGuid, In->StorePartitionGuid, 16u);
        g_Global.StoreConfigured = TRUE;
        g_Global.StoreInvalidatedByPassthrough = FALSE;
        g_Store.BootLoadAttempted = TRUE;

        status = StrataStoreScanAndBindLocked(In->StorePartitionGuid, FALSE);
        if (NT_SUCCESS(status)) {
            NTSTATUS regStatus = StrataWriteStorePartitionGuid(In->StorePartitionGuid);
            if (!NT_SUCCESS(regStatus)) {
                PVOID rollbackNotify = NULL;
                StrataStoreUnbindLocked(FALSE, &rollbackNotify);
                if (rollbackNotify != NULL) {
                    (VOID) StrataStoreQueueTargetUnregisterLocked(rollbackNotify);
                }
                g_Global.StoreConfigured = FALSE;
                RtlZeroMemory(g_Global.StorePartitionGuid, sizeof(g_Global.StorePartitionGuid));
                status = regStatus;
            } else {
                (VOID) StrataStoreEnsureInterfaceNotifyLocked();
                g_Store.LastStatus = STATUS_SUCCESS;
            }
        } else {
            g_Global.StoreConfigured = FALSE;
            RtlZeroMemory(g_Global.StorePartitionGuid, sizeof(g_Global.StorePartitionGuid));
            g_Store.LastStatus = status;
        }
        StrataUnlockStore();

        if (oldTargetNotify != NULL) {
            (VOID) IoUnregisterPlugPlayNotificationEx(oldTargetNotify);
        }
        StrataStoreDrainUnregisterQueue();
        return status;
    }

    case STRATA_STORE_ACTION_CLEAR: {
        StrataLockStore();
        if (g_Store.Bound && !g_Global.PassthroughMode) {
            (VOID)
                StrataStoreInvalidateBothSlotsLocked(g_Store.SlotSeq, g_Global.StorePartitionGuid);
        }
        StrataStoreUnbindLocked(FALSE, &oldTargetNotify);
        g_Global.StoreConfigured = FALSE;
        g_Global.StoreInvalidatedByPassthrough = FALSE;
        WriteRelease(&g_Global.StoreClearInvalidatedRegPending, 0);
        RtlZeroMemory(g_Global.StorePartitionGuid, sizeof(g_Global.StorePartitionGuid));
        g_Store.SlotSeq = 0ULL;
        g_Store.LastSlot = -1;
        g_Store.LoadedOnBoot = FALSE;
        g_Store.PersistedVolumes = 0u;
        status = StrataDeleteStoreParams();
        g_Store.LastStatus = status;
        StrataUnlockStore();

        if (oldTargetNotify != NULL) {
            (VOID) IoUnregisterPlugPlayNotificationEx(oldTargetNotify);
        }
        StrataStoreDrainUnregisterQueue();
        return status;
    }

    case STRATA_STORE_ACTION_INVALIDATE: {
        if (g_Global.PassthroughMode) {
            status = StrataWriteStoreInvalidatedFlag(1u);
            if (NT_SUCCESS(status)) {
                g_Global.StoreInvalidatedByPassthrough = TRUE;
            }
            return status;
        }

        StrataLockStore();
        if (!g_Global.StoreConfigured) {
            status = STATUS_OBJECT_NAME_NOT_FOUND;
        } else {
            if (!g_Store.Bound) {
                status = StrataStoreScanAndBindLocked(g_Global.StorePartitionGuid, FALSE);
            } else {
                status = STATUS_SUCCESS;
            }
            if (NT_SUCCESS(status)) {
                status = StrataStoreInvalidateBothSlotsLocked(g_Store.SlotSeq,
                                                              g_Global.StorePartitionGuid);
                StrataStoreFreePendingLocked();
            }
        }
        g_Store.LastStatus = status;
        StrataUnlockStore();
        return status;
    }

    default:
        return STATUS_INVALID_PARAMETER;
    }
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static BOOLEAN
StrataStoreCopyVolumeSlice(_Inout_ PSTRATA_VOLUME_CTX Vol, _In_ ULONG64 ExpectedBitmapBytes,
                           _In_ ULONG64 VolOffset, _Out_writes_bytes_all_(WantBytes) PUCHAR OutBuf,
                           _In_ ULONG WantBytes)
{
    BOOLEAN ok = FALSE;
    StrataLockVolumeState(Vol);
    const STRATA_BITMAP_STATE *state =
        (const STRATA_BITMAP_STATE *)ReadPointerAcquire(&Vol->ActiveState);
    if (state != NULL && StrataCbtGetMode(state) == STRATA_MODE_NORMAL &&
        state->BitmapBytes == ExpectedBitmapBytes) {
        STRATA_U64 copied = 0ULL;
        if (StrataCbtReadActiveChunk(state, VolOffset, OutBuf, (STRATA_U64)WantBytes, &copied) &&
            copied == (STRATA_U64)WantBytes) {
            ok = TRUE;
        }
    }
    StrataUnlockVolumeState(Vol);
    return ok;
}

_Use_decl_annotations_ VOID StrataStoreHandleShutdown(VOID)
{
    /*
     * LastChanceShutdown: strictly non-paged, ZERO heap allocations, ZERO file I/O.
     * Writes directory + bitmap payload first, flushes media, writes VALID_SHUTDOWN header last,
     * and flushes media again.
     */
    if (!g_Store.Initialized || g_Global.PassthroughMode) {
        return;
    }

    StrataLockStore();
    if (!g_Store.Bound || g_Store.TargetDeviceObject == NULL || g_Store.TargetFileObject == NULL ||
        g_Store.BounceBuffer == NULL || g_Store.HeaderStage == NULL || g_Store.DirStage == NULL ||
        g_Store.ShutdownVols == NULL) {
        StrataUnlockStore();
        return;
    }

    /* Snapshot up to STRATA_STORE_MAX_VOLUMES referenced WDFDEVICEs under VolumeListLock. */
    ULONG candCount = 0u;
    WdfWaitLockAcquire(g_Global.VolumeListLock, NULL);
    for (PLIST_ENTRY e = g_Global.VolumeList.Flink;
         e != &g_Global.VolumeList && candCount < STRATA_STORE_MAX_VOLUMES; e = e->Flink) {
        PSTRATA_VOLUME_CTX v = CONTAINING_RECORD(e, STRATA_VOLUME_CTX, ListEntry);
        WdfObjectReference(v->Device);
        g_Store.ShutdownVols[candCount].Device = v->Device;
        g_Store.ShutdownVols[candCount].BitmapBytes = 0ULL;
        g_Store.ShutdownVols[candCount].AllZero = FALSE;
        candCount++;
    }
    WdfWaitLockRelease(g_Global.VolumeListLock);

    if (candCount == 0u) {
        StrataUnlockStore();
        return;
    }

    RtlZeroMemory(g_Store.DirStage, STRATA_STORE_MAX_DIR_BYTES);
    STRATA_STORE_VOL_ENTRY *dirEntries = (STRATA_STORE_VOL_ENTRY *)(PVOID)g_Store.DirStage;

    ULONG acceptedCount = 0u;
    ULONG64 rawPayloadUsed = 0ULL;

    /* Pass 1: filter eligible GPT volumes, detect ALL_ZERO clean volumes, and enforce SlotBytes. */
    for (ULONG i = 0u; i < candCount; i++) {
        WDFDEVICE dev = g_Store.ShutdownVols[i].Device;
        PSTRATA_VOLUME_CTX vol = StrataGetVolumeCtx(dev);
        BOOLEAN accepted = FALSE;
        ULONG64 entryBitmapBytes = 0ULL;
        BOOLEAN allZero = FALSE;

        StrataLockVolumeState(vol);
        STRATA_BITMAP_STATE *state = (STRATA_BITMAP_STATE *)ReadPointerAcquire(&vol->ActiveState);
        if (state != NULL && vol->HasGptPartitionGuid &&
            !StrataStoreGuidIsZero(vol->GptPartitionGuid) &&
            !StrataStoreGuidIsZero(vol->ContinuityId) && ReadAcquire(&vol->Suppressed) == 0 &&
            StrataCbtGetMode(state) == STRATA_MODE_NORMAL &&
            (StrataCbtQueryFlags(state) &
             (STRATA_VOL_FLAG_OVERFLOW | STRATA_VOL_FLAG_RESYNC_REQUIRED)) == 0u &&
            state->CurrentEpochId >= 1ULL) {
            BOOLEAN dup = FALSE;
            for (ULONG j = 0u; j < acceptedCount; j++) {
                if (StrataStoreGuidEquals(dirEntries[j].GptPartitionGuid, vol->GptPartitionGuid)) {
                    dup = TRUE;
                    break;
                }
            }
            if (!dup) {
                allZero = StrataCbtIsActiveEpochAllZero(state) ? TRUE : FALSE;
                if (StrataStoreCanFitEntry(g_Store.SlotBytes, acceptedCount, rawPayloadUsed,
                                           state->BitmapBytes,
                                           allZero ? STRATA_TRUE : STRATA_FALSE)) {
                    STRATA_STORE_VOL_ENTRY *ent = &dirEntries[acceptedCount];
                    RtlZeroMemory(ent, sizeof(*ent));
                    RtlCopyMemory(ent->GptPartitionGuid, vol->GptPartitionGuid, 16u);
                    RtlCopyMemory(ent->ContinuityId, vol->ContinuityId, 16u);
                    ent->VolumeSizeBytes = state->VolumeSizeBytes;
                    ent->BlockCount = state->BlockCount;
                    ent->CurrentEpochId = state->CurrentEpochId;
                    ent->Flags = allZero ? STRATA_STORE_VOL_ALL_ZERO : 0u;
                    ent->Reserved0 = 0u;
                    ent->BitmapOffset = allZero ? 0ULL : rawPayloadUsed;
                    ent->BitmapBytes = allZero ? 0ULL : state->BitmapBytes;

                    entryBitmapBytes = state->BitmapBytes;
                    if (!allZero) {
                        rawPayloadUsed += state->BitmapBytes;
                    }
                    accepted = TRUE;
                }
            }
        }
        StrataUnlockVolumeState(vol);

        if (accepted) {
            g_Store.ShutdownVols[acceptedCount].Device = dev;
            g_Store.ShutdownVols[acceptedCount].BitmapBytes = entryBitmapBytes;
            g_Store.ShutdownVols[acceptedCount].AllZero = allZero;
            acceptedCount++;
        } else {
            WdfObjectDereference(dev);
        }
    }

    if (acceptedCount == 0u) {
        StrataUnlockStore();
        return;
    }

    ULONG64 dirBytes = StrataStoreDirBytesForCount(acceptedCount);
    ULONG64 payloadBytes = StrataStoreAlignUpPage(rawPayloadUsed);
    LONG targetSlot = (g_Store.LastSlot == 0) ? 1 : 0;
    ULONG64 nextSeq = g_Store.SlotSeq + 1ULL;
    ULONG64 slotBase = (targetSlot == 0) ? 0ULL : g_Store.SlotBytes;

    STRATA_SHA256_CTX payloadSha;
    StrataSha256Init(&payloadSha);
    StrataSha256Update(&payloadSha, g_Store.DirStage, dirBytes);

    /* Pass 2: write Directory then stream 4 KiB-aligned Payload through 64 KiB BounceBuffer. */
    RtlCopyMemory(g_Store.BounceBuffer, g_Store.DirStage, (SIZE_T)dirBytes);
    NTSTATUS status = StrataStoreReadWriteRaw(g_Store.TargetDeviceObject, g_Store.TargetFileObject,
                                              IRP_MJ_WRITE, g_Store.BounceBuffer, (ULONG)dirBytes,
                                              slotBase + STRATA_STORE_PAGE_SIZE);

    ULONG bounceUsed = 0u;
    ULONG64 diskWriteOff = slotBase + STRATA_STORE_PAGE_SIZE + dirBytes;
    for (ULONG i = 0u; NT_SUCCESS(status) && i < acceptedCount; i++) {
        if (g_Store.ShutdownVols[i].AllZero) {
            continue;
        }
        PSTRATA_VOLUME_CTX vol = StrataGetVolumeCtx(g_Store.ShutdownVols[i].Device);
        ULONG64 totalVolBytes = g_Store.ShutdownVols[i].BitmapBytes;
        ULONG64 volOff = 0ULL;

        while (volOff < totalVolBytes) {
            ULONG avail = STRATA_STORE_IO_CHUNK - bounceUsed;
            ULONG64 rem = totalVolBytes - volOff;
            ULONG want = (rem < (ULONG64)avail) ? (ULONG)rem : avail;

            if (!StrataStoreCopyVolumeSlice(vol, totalVolBytes, volOff,
                                            g_Store.BounceBuffer + bounceUsed, want)) {
                status = STATUS_INVALID_DEVICE_STATE;
                break;
            }
            volOff += want;
            bounceUsed += want;

            if (bounceUsed == STRATA_STORE_IO_CHUNK) {
                StrataSha256Update(&payloadSha, g_Store.BounceBuffer, STRATA_STORE_IO_CHUNK);
                status = StrataStoreReadWriteRaw(
                    g_Store.TargetDeviceObject, g_Store.TargetFileObject, IRP_MJ_WRITE,
                    g_Store.BounceBuffer, STRATA_STORE_IO_CHUNK, diskWriteOff);
                if (!NT_SUCCESS(status)) {
                    break;
                }
                diskWriteOff += STRATA_STORE_IO_CHUNK;
                bounceUsed = 0u;
            }
        }
    }

    if (NT_SUCCESS(status) && bounceUsed > 0u) {
        ULONG flushLen = (ULONG)StrataStoreAlignUpPage((STRATA_U64)bounceUsed);
        if (flushLen > bounceUsed) {
            RtlZeroMemory(g_Store.BounceBuffer + bounceUsed, flushLen - bounceUsed);
        }
        StrataSha256Update(&payloadSha, g_Store.BounceBuffer, flushLen);
        status =
            StrataStoreReadWriteRaw(g_Store.TargetDeviceObject, g_Store.TargetFileObject,
                                    IRP_MJ_WRITE, g_Store.BounceBuffer, flushLen, diskWriteOff);
    }

    /* Flush directory + payload to media BEFORE writing the VALID_SHUTDOWN header. */
    if (NT_SUCCESS(status)) {
        status = StrataStoreFlushRaw(g_Store.TargetDeviceObject, g_Store.TargetFileObject);
    }

    if (NT_SUCCESS(status)) {
        STRATA_U8 payloadDigest[STRATA_STORE_SHA256_LEN];
        StrataSha256Final(&payloadSha, payloadDigest);
        StrataStoreBuildHeader(g_Store.HeaderStage, STRATA_STORE_STATE_VALID_SHUTDOWN, nextSeq,
                               g_Global.StorePartitionGuid, acceptedCount, dirBytes, payloadBytes,
                               payloadDigest);
        status = StrataStoreReadWriteRaw(g_Store.TargetDeviceObject, g_Store.TargetFileObject,
                                         IRP_MJ_WRITE, g_Store.HeaderStage, STRATA_STORE_PAGE_SIZE,
                                         slotBase);
    }

    if (NT_SUCCESS(status)) {
        status = StrataStoreFlushRaw(g_Store.TargetDeviceObject, g_Store.TargetFileObject);
    }

    if (NT_SUCCESS(status)) {
        g_Store.SlotSeq = nextSeq;
        g_Store.LastSlot = targetSlot;
    }
    g_Store.LastStatus = status;

    for (ULONG i = 0u; i < acceptedCount; i++) {
        WdfObjectDereference(g_Store.ShutdownVols[i].Device);
        g_Store.ShutdownVols[i].Device = NULL;
    }

    StrataUnlockStore();
}
