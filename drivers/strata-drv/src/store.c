/* SPDX-License-Identifier: CC0-1.0 */

/*
 * Kernel-mode Model 1B raw 16..64 MiB GPT partition CBT persistence and
 * LastChanceShutdown writer.
 *
 * Strict Microsoft Learn IoRegisterLastChanceShutdownNotification invariants:
 * - Zero PAGE/ALLOC_PRAGMA sections (all code and pool buffers are NonPagedNx).
 * - All binding staging/I/O resources (one contiguous 72 KiB 4 KiB-aligned
 *   NonPagedNx buffer split into 64 KiB BounceBuffer + 8 KiB DirStage,
 *   embedded ShutdownVols array, reusable PIRP, and preallocated non-paged
 *   source/partial PMDLs) are preallocated at bind time; all raw slot
 *   reads/writes/flushes reuse this bounce/IRP/MDL engine so
 *   LastChanceShutdown performs ZERO heap allocations and ZERO file I/O.
 * - Lock order: g_Store.Lock (StoreLock) -> g_Global.VolumeListLock (briefly to
 *   snapshot WDFDEVICE references), vol->StateLock, or leaf spinlock
 *   PostShutdownIrpLock (<= DISPATCH_LEVEL, protecting PostShutdownIrpList and
 *   ShutdownInvalidated = 1 publication). StoreLock is NEVER nested with
 *   BootGuardLock or vol->ReconcileLock, never acquired while holding
 *   PostShutdownIrpLock or vol->StateLock, and PnP enumeration, registration,
 *   unregistration, ZwOpenFile/ZwClose/IOCTL probes, and ObDereferenceObject are
 *   ALWAYS performed strictly outside StoreLock.
 */

#include "driver.h"

#define STRATA_STORE_IO_CHUNK (64u * 1024u)
#define STRATA_STORE_VOL_BATCH 32u

C_ASSERT(STRATA_STORE_MAX_DIR_BYTES >= (2u * STRATA_STORE_PAGE_SIZE));
C_ASSERT(STRATA_STORE_MAX_DIR_BYTES <= STRATA_STORE_IO_CHUNK);
C_ASSERT((STRATA_STORE_PAGE_SIZE + (STRATA_STORE_MAX_VOLUMES * sizeof(STRATA_STORE_VOL_ENTRY))) <=
         STRATA_STORE_IO_CHUNK);

/*
 * Standard WDK PnP/storage interface GUIDs defined locally to avoid <initguid.h>
 * colliding with WDF/wdmsec header definitions across translation units.
 * volmgr.sys publishes custom-GPT-type raw partitions under GUID_DEVINTERFACE_HIDDEN_VOLUME
 * (and non-hidden volumes under GUID_DEVINTERFACE_VOLUME); GUID_DEVINTERFACE_PARTITION is
 * unused on modern Windows.
 */
#define STRATA_STORE_IFACE_COUNT 2u
static const GUID kGuidDevInterfaceHiddenVolume = {
    0x7f108a28L, 0x9833, 0x4b3b, {0xb7, 0x80, 0x2c, 0x6b, 0x5f, 0xa5, 0xc0, 0x62}};
static const GUID kGuidDevInterfaceVolume = {
    0x53f5630dL, 0xb6bf, 0x11d0, {0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b}};
static const GUID *const kStoreInterfaceGuids[STRATA_STORE_IFACE_COUNT] = {
    &kGuidDevInterfaceHiddenVolume,
    &kGuidDevInterfaceVolume,
};
static const GUID kGuidDeviceInterfaceArrival = {
    0xcb3a4004L, 0x46f0, 0x11d0, {0xb0, 0x8f, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3f}};
static const GUID kGuidTargetDeviceQueryRemove = {
    0xcb3a4006L, 0x46f0, 0x11d0, {0xb0, 0x8f, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3f}};
static const GUID kGuidTargetDeviceRemoveCancelled = {
    0xcb3a4007L, 0x46f0, 0x11d0, {0xb0, 0x8f, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3f}};
static const GUID kGuidTargetDeviceRemoveComplete = {
    0xcb3a4008L, 0x46f0, 0x11d0, {0xb0, 0x8f, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3f}};

typedef struct _STRATA_STORE_SHUTDOWN_VOL {
    WDFDEVICE Device;
    ULONG64 BitmapBytes;
    BOOLEAN AllZero;
} STRATA_STORE_SHUTDOWN_VOL, *PSTRATA_STORE_SHUTDOWN_VOL;

typedef enum _STRATA_BINDING_STATE {
    STRATA_BINDING_CREATING = 0,
    STRATA_BINDING_ACTIVE = 1,
    STRATA_BINDING_PENDING_REMOVE = 2,
    STRATA_BINDING_RETIRING = 3
} STRATA_BINDING_STATE;

/*
 * Heap-allocated binding context passed to IoRegisterPlugPlayNotification so
 * target-device callbacks match by monotonic BindGen (zero PFILE_OBJECT ABA)
 * and retire via an unbounded intrusive LIST_ENTRY (zero dropped unregisters).
 */
typedef struct _STRATA_STORE_BINDING {
    LIST_ENTRY ListEntry;
    ULONG64 BindGen;
    STRATA_BINDING_STATE State;
    PVOID NotifyEntry;
    /* OBJ_KERNEL_HANDLE kept open across binding lifetime so IRP_MJ_CLEANUP cannot precede I/O. */
    HANDLE FileHandle;
    PFILE_OBJECT FileObject;
    PDEVICE_OBJECT DeviceObject;
    /* Non-dereferenced bind-time \FileSystem\RAW VPB snapshots (pinned by FileHandle). */
    PVPB BoundVpb;
    PDEVICE_OBJECT BoundFsDevice;
    ULONG64 PartitionBytes;
    ULONG64 SlotBytes;
    /* Single 72 KiB NonPagedNx allocation: [0..64 KiB) BounceBuffer, [64..72 KiB) DirStage. */
    PUCHAR BounceBuffer;
    PUCHAR DirStage;
    PIRP ShutdownIrp;
    PMDL ShutdownMdl;
    PMDL ShutdownPartialMdl;
    BOOLEAN Removed;
    STRATA_STORE_SHUTDOWN_VOL ShutdownVols[STRATA_STORE_MAX_VOLUMES];
} STRATA_STORE_BINDING, *PSTRATA_STORE_BINDING;

typedef struct _STRATA_STORE_CTX {
    KMUTEX Lock;
    KSPIN_LOCK PostShutdownIrpLock;
    PDRIVER_OBJECT DriverObject;
    WDFDEVICE ControlDevice;
    WDFWORKITEM ProbeWorkItem;
    WDFWORKITEM UnregisterTargetWorkItem;
    WDFWORKITEM PostShutdownWorkItem;
    volatile LONG ProbePending;
    volatile LONG Unloading;
    volatile LONG ShutdownCommitArmed;
    volatile LONG ShutdownSlotCommitted;
    volatile LONG ShutdownInvalidated;
    volatile LONG64 NextBindGen;
    PVOID InterfaceNotifyEntries[STRATA_STORE_IFACE_COUNT];
    PSTRATA_STORE_BINDING ActiveBinding;
    LIST_ENTRY PendingRemoveList;
    LIST_ENTRY UnregisterList;
    LIST_ENTRY PostShutdownIrpList;
    ULONG64 SlotSeq;
    LONG LastSlot;
    ULONG PersistedVolumes;
    NTSTATUS LastStatus;
    BOOLEAN LockInitialized;
    BOOLEAN Initialized;
    BOOLEAN LoadedOnBoot;
    BOOLEAN BootLoadAttempted;
    STRATA_STORE_VOL_ENTRY PendingEntries[STRATA_STORE_MAX_VOLUMES];
    BOOLEAN PendingConsumed[STRATA_STORE_MAX_VOLUMES];
    _Field_range_(0, STRATA_STORE_MAX_VOLUMES) ULONG PendingCount;
    PUCHAR PendingPayload;
    ULONG64 PendingPayloadBytes;
} STRATA_STORE_CTX;

static STRATA_STORE_CTX g_Store;

static EVT_WDF_WORKITEM StrataStoreProbeWorkItem;
static EVT_WDF_WORKITEM StrataStoreUnregisterWorkItem;
static EVT_WDF_WORKITEM StrataStorePostShutdownWorkItem;
static DRIVER_NOTIFICATION_CALLBACK_ROUTINE StrataStoreInterfaceCallback;
static DRIVER_NOTIFICATION_CALLBACK_ROUTINE StrataStoreTargetChangeCallback;
static IO_COMPLETION_ROUTINE StrataStoreSyncIrpCompletion;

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
}

_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_INLINE BOOLEAN
StrataStoreBindingReady(_In_opt_ const STRATA_STORE_BINDING *Binding)
{
    return (Binding != NULL && !Binding->Removed && Binding->DeviceObject != NULL &&
            Binding->FileHandle != NULL && Binding->FileObject != NULL &&
            Binding->BounceBuffer != NULL && Binding->DirStage != NULL &&
            Binding->ShutdownIrp != NULL && Binding->ShutdownMdl != NULL &&
            Binding->ShutdownPartialMdl != NULL)
               ? TRUE
               : FALSE;
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
_Requires_lock_held_(g_Store.Lock) static NTSTATUS
StrataStorePersistInvalidatedLocked(_In_ BOOLEAN Invalidated)
{
    g_Global.StoreInvalidatedByPassthrough = Invalidated;
    NTSTATUS status = StrataWriteStoreInvalidatedFlag(Invalidated ? 1u : 0u);
    WriteRelease(&g_Global.StoreInvalidatedRegDirty, NT_SUCCESS(status) ? 0 : 1);
    return status;
}

_IRQL_requires_(PASSIVE_LEVEL) _Requires_lock_held_(g_Store.Lock) static VOID
StrataStoreSetInvalidatedLocked(_In_ BOOLEAN Invalidated)
{
    g_Global.StoreInvalidatedByPassthrough = Invalidated;
    if (NT_SUCCESS(StrataWriteStoreInvalidatedFlag(Invalidated ? 1u : 0u))) {
        WriteRelease(&g_Global.StoreInvalidatedRegDirty, 0);
    } else {
        WriteRelease(&g_Global.StoreInvalidatedRegDirty, 1);
    }
}

_IRQL_requires_max_(DISPATCH_LEVEL) static BOOLEAN StrataGuidsMatch(_In_ const GUID *A,
                                                                    _In_ const GUID *B)
{
    return (RtlCompareMemory(A, B, sizeof(GUID)) == sizeof(GUID)) ? TRUE : FALSE;
}

_Use_decl_annotations_ VOID StrataStoreScheduleProbe(VOID)
{
    if (!g_Global.PassthroughMode && ReadAcquire(&g_Store.Unloading) == 0 &&
        ReadAcquire(&g_Global.ShuttingDown) == 0 && g_Store.ProbeWorkItem != NULL &&
        InterlockedExchange(&g_Store.ProbePending, 1) == 0) {
        WdfWorkItemEnqueue(g_Store.ProbeWorkItem);
    }
}

/* Strictly called outside g_Store.Lock; closes FileHandle right before
 * ObDereferenceObject(FileObj). */
_IRQL_requires_(PASSIVE_LEVEL) static VOID
StrataStoreReleaseRawHandles(_In_opt_ PDEVICE_OBJECT DevObj, _In_opt_ HANDLE FileHandle,
                             _In_opt_ PFILE_OBJECT FileObj)
{
    if (DevObj != NULL) {
        ObDereferenceObject(DevObj);
    }
    if (FileHandle != NULL) {
        (VOID) ZwClose(FileHandle);
    }
    if (FileObj != NULL) {
        ObDereferenceObject(FileObj);
    }
}

_Use_decl_annotations_ static NTSTATUS StrataStoreSyncIrpCompletion(PDEVICE_OBJECT DeviceObject,
                                                                    PIRP Irp, PVOID Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Irp);
    if (Context != NULL) {
        (VOID) KeSetEvent((PKEVENT)Context, IO_NO_INCREMENT, FALSE);
    }
    /* Caller owns the preallocated IRP; stop I/O Manager completion immediately. */
    return STATUS_MORE_PROCESSING_REQUIRED;
}

_Success_(NT_SUCCESS(return) || return == STATUS_BUFFER_OVERFLOW) _Must_inspect_result_
_IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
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

/*
 * Non-paged VPB guard safe at LastChanceShutdown (zero Ob/string/paged calls): rejects raw
 * writes if a filesystem mounted on the partition after bind time, allowing a mounted VPB only
 * when it still matches the bind-time \FileSystem\RAW VPB and volume device object.
 */
_Must_inspect_result_ _IRQL_requires_max_(DISPATCH_LEVEL) static BOOLEAN
StrataStoreIsBindingVpbIntact(_In_ const STRATA_STORE_BINDING *Binding)
{
    if (Binding->FileObject == NULL || Binding->FileObject->DeviceObject == NULL) {
        return FALSE;
    }

    KIRQL vpbIrql = PASSIVE_LEVEL;
    IoAcquireVpbSpinLock(&vpbIrql);
    /* WDK IoAcquireVpbSpinLock synchronizes DEVICE_OBJECT.Vpb for raw-mount detection. */
#pragma warning(suppress : 28175)
    PVPB devVpb = Binding->FileObject->DeviceObject->Vpb;
    BOOLEAN intact = FALSE;
    if (devVpb == NULL || (devVpb->Flags & VPB_MOUNTED) == 0) {
        intact = TRUE;
    } else if (Binding->BoundVpb != NULL && Binding->BoundFsDevice != NULL &&
               devVpb == Binding->BoundVpb && Binding->FileObject->Vpb == Binding->BoundVpb &&
               devVpb->DeviceObject == Binding->BoundFsDevice) {
        intact = TRUE;
    }
    IoReleaseVpbSpinLock(vpbIrql);
    return intact;
}

/*
 * Zero-allocation synchronous raw partition IRP helper reusing Binding->ShutdownIrp
 * (and ShutdownMdl/ShutdownPartialMdl when MdlLength > 0).
 */
_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
_Requires_lock_held_(g_Store.Lock) static NTSTATUS
StrataStoreRunSyncIrpLocked(_In_ PSTRATA_STORE_BINDING Binding, _In_ UCHAR MajorFunction,
                            _In_ ULONG IrpFlags, _In_ ULONG MdlLength, _In_ ULONG64 ByteOffset,
                            _Out_opt_ PULONG_PTR OutInformation)
{
    if (OutInformation != NULL) {
        *OutInformation = 0u;
    }

    KEVENT event;
    KeInitializeEvent(&event, NotificationEvent, FALSE);

    PIRP irp = Binding->ShutdownIrp;
    IoReuseIrp(irp, STATUS_SUCCESS);
    irp->Tail.Overlay.Thread = PsGetCurrentThread();
    irp->RequestorMode = KernelMode;
    irp->Flags = IrpFlags;

    if (MdlLength > 0u) {
        IoBuildPartialMdl(Binding->ShutdownMdl, Binding->ShutdownPartialMdl, Binding->BounceBuffer,
                          MdlLength);
        irp->MdlAddress = Binding->ShutdownPartialMdl;
    } else {
        irp->MdlAddress = NULL;
    }

    PIO_STACK_LOCATION irpSp = IoGetNextIrpStackLocation(irp);
    irpSp->MajorFunction = MajorFunction;
    irpSp->MinorFunction = 0u;
    irpSp->Flags = 0u;
    irpSp->FileObject = Binding->FileObject;
    if (MajorFunction == IRP_MJ_READ) {
        irpSp->Parameters.Read.Length = MdlLength;
        irpSp->Parameters.Read.Key = 0u;
        irpSp->Parameters.Read.ByteOffset.QuadPart = (LONGLONG)ByteOffset;
    } else if (MajorFunction == IRP_MJ_WRITE) {
        irpSp->Parameters.Write.Length = MdlLength;
        irpSp->Parameters.Write.Key = 0u;
        irpSp->Parameters.Write.ByteOffset.QuadPart = (LONGLONG)ByteOffset;
    }

    IoSetCompletionRoutine(irp, StrataStoreSyncIrpCompletion, &event, TRUE, TRUE, TRUE);

    NTSTATUS status = IoCallDriver(Binding->DeviceObject, irp);
    if (status == STATUS_PENDING) {
        (VOID) KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
        status = irp->IoStatus.Status;
    } else if (NT_SUCCESS(status)) {
        status = irp->IoStatus.Status;
    }
    if (OutInformation != NULL) {
        *OutInformation = irp->IoStatus.Information;
    }

    if (MdlLength > 0u) {
        irp->MdlAddress = NULL;
        MmPrepareMdlForReuse(Binding->ShutdownPartialMdl);
    }
    return status;
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
_Requires_lock_held_(g_Store.Lock) static NTSTATUS
StrataStoreTransferBounceLocked(_In_ PSTRATA_STORE_BINDING Binding, _In_ UCHAR MajorFunction,
                                _In_ ULONG Length, _In_ ULONG64 ByteOffset)
{
    if (!StrataStoreBindingReady(Binding) ||
        (MajorFunction != IRP_MJ_READ && MajorFunction != IRP_MJ_WRITE) || Length == 0u ||
        Length > STRATA_STORE_IO_CHUNK || (Length & (STRATA_STORE_PAGE_SIZE - 1u)) != 0u ||
        (ByteOffset & ((ULONG64)STRATA_STORE_PAGE_SIZE - 1ULL)) != 0ULL ||
        ByteOffset > Binding->PartitionBytes ||
        (ULONG64)Length > (Binding->PartitionBytes - ByteOffset)) {
        return STATUS_INVALID_PARAMETER;
    }
    if (MajorFunction == IRP_MJ_WRITE && !StrataStoreIsBindingVpbIntact(Binding)) {
        return STATUS_ACCESS_DENIED;
    }

    ULONG_PTR transferred = 0u;
    NTSTATUS status = StrataStoreRunSyncIrpLocked(Binding, MajorFunction, IRP_NOCACHE, Length,
                                                  ByteOffset, &transferred);
    if (NT_SUCCESS(status) && transferred < (ULONG_PTR)Length) {
        return STATUS_DATA_ERROR;
    }
    return status;
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
_Requires_lock_held_(g_Store.Lock) static NTSTATUS
StrataStoreFlushLocked(_In_ PSTRATA_STORE_BINDING Binding)
{
    if (!StrataStoreBindingReady(Binding)) {
        return STATUS_DEVICE_NOT_READY;
    }
    return StrataStoreRunSyncIrpLocked(Binding, IRP_MJ_FLUSH_BUFFERS, 0u, 0u, 0ULL, NULL);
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

/*
 * Finalizes and frees a RETIRING binding strictly outside g_Store.Lock:
 * releases DeviceObject/FileHandle/FileObject first, then waits for target PnP
 * notification unregistration to finish before releasing pool/IRP/MDL memory.
 */
_IRQL_requires_(PASSIVE_LEVEL) static VOID
StrataStoreRetireBinding(_In_ __drv_freesMem(Mem) PSTRATA_STORE_BINDING Binding)
{
    PDEVICE_OBJECT dev = Binding->DeviceObject;
    HANDLE handle = Binding->FileHandle;
    PFILE_OBJECT file = Binding->FileObject;
    Binding->DeviceObject = NULL;
    Binding->FileHandle = NULL;
    Binding->FileObject = NULL;
    Binding->BoundVpb = NULL;
    Binding->BoundFsDevice = NULL;
    StrataStoreReleaseRawHandles(dev, handle, file);

    if (Binding->NotifyEntry != NULL) {
        (VOID) IoUnregisterPlugPlayNotificationEx(Binding->NotifyEntry);
        Binding->NotifyEntry = NULL;
    }
    if (Binding->ShutdownPartialMdl != NULL) {
        IoFreeMdl(Binding->ShutdownPartialMdl);
        Binding->ShutdownPartialMdl = NULL;
    }
    if (Binding->ShutdownMdl != NULL) {
        IoFreeMdl(Binding->ShutdownMdl);
        Binding->ShutdownMdl = NULL;
    }
    if (Binding->ShutdownIrp != NULL) {
        IoFreeIrp(Binding->ShutdownIrp);
        Binding->ShutdownIrp = NULL;
    }
    Binding->DirStage = NULL;
    if (Binding->BounceBuffer != NULL) {
        ExFreePoolWithTag(Binding->BounceBuffer, STRATA_POOL_TAG);
        Binding->BounceBuffer = NULL;
    }
    ExFreePoolWithTag(Binding, STRATA_POOL_TAG);
}

_IRQL_requires_(PASSIVE_LEVEL) static VOID StrataStoreRetireList(_Inout_ PLIST_ENTRY LocalList)
{
    while (!IsListEmpty(LocalList)) {
        PLIST_ENTRY entry = RemoveHeadList(LocalList);
        InitializeListHead(entry);
        PSTRATA_STORE_BINDING binding = CONTAINING_RECORD(entry, STRATA_STORE_BINDING, ListEntry);
        StrataStoreRetireBinding(binding);
    }
}

_IRQL_requires_(PASSIVE_LEVEL) static VOID StrataStoreDrainUnregisterList(VOID)
{
    for (;;) {
        PSTRATA_STORE_BINDING binding = NULL;
        StrataLockStore();
        if (!IsListEmpty(&g_Store.UnregisterList)) {
            PLIST_ENTRY entry = RemoveHeadList(&g_Store.UnregisterList);
            InitializeListHead(entry);
            binding = CONTAINING_RECORD(entry, STRATA_STORE_BINDING, ListEntry);
        }
        StrataUnlockStore();

        if (binding == NULL) {
            break;
        }
        StrataStoreRetireBinding(binding);
    }
}

_Use_decl_annotations_ static VOID StrataStoreUnregisterWorkItem(WDFWORKITEM WorkItem)
{
    UNREFERENCED_PARAMETER(WorkItem);
    StrataStoreDrainUnregisterList();
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
_Requires_lock_held_(g_Store.Lock) static PSTRATA_STORE_BINDING
StrataStoreDetachActiveLocked(VOID)
{
    PSTRATA_STORE_BINDING binding = g_Store.ActiveBinding;
    g_Store.ActiveBinding = NULL;
    if (binding != NULL) {
        binding->Removed = TRUE;
        binding->State = STRATA_BINDING_RETIRING;
    }
    StrataStoreFreePendingLocked();
    return binding;
}

_IRQL_requires_(PASSIVE_LEVEL) _Requires_lock_held_(g_Store.Lock) static VOID
StrataStoreDetachPendingRemoveListLocked(_Inout_ PLIST_ENTRY OutLocalList)
{
    while (!IsListEmpty(&g_Store.PendingRemoveList)) {
        PLIST_ENTRY entry = RemoveHeadList(&g_Store.PendingRemoveList);
        PSTRATA_STORE_BINDING binding = CONTAINING_RECORD(entry, STRATA_STORE_BINDING, ListEntry);
        binding->Removed = TRUE;
        binding->State = STRATA_BINDING_RETIRING;
        InsertTailList(OutLocalList, entry);
    }
}

_IRQL_requires_max_(DISPATCH_LEVEL) static VOID
StrataStoreOrderNonLastFirst(_In_ LONG LastSlot, _Out_ STRATA_U32 *OutFirstMask,
                             _Out_ STRATA_U32 *OutSecondMask)
{
    if (LastSlot == 0) {
        *OutFirstMask = STRATA_STORE_SLOT_MASK_B;
        *OutSecondMask = STRATA_STORE_SLOT_MASK_A;
    } else {
        *OutFirstMask = STRATA_STORE_SLOT_MASK_A;
        *OutSecondMask = STRATA_STORE_SLOT_MASK_B;
    }
}

/*
 * Writes CONSUMED(SlotSeq) to up to two single-slot masks strictly in order with an
 * IRP_MJ_FLUSH_BUFFERS barrier after each slot, returning immediately on error so a failed
 * first-slot write/flush never touches or downgrades the second slot. Zero allocations, zero
 * file/registry I/O (LastChanceShutdown-safe).
 */
_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
_Requires_lock_held_(g_Store.Lock) static NTSTATUS
StrataStoreWriteConsumedOrderedLocked(_In_ PSTRATA_STORE_BINDING Binding,
                                      _In_ STRATA_U32 FirstSlotMask, _In_ STRATA_U32 SecondSlotMask,
                                      _In_ ULONG64 SlotSeq,
                                      _In_reads_bytes_(16) const UCHAR StoreGuid[16])
{
    if (!StrataStoreBindingReady(Binding)) {
        return STATUS_DEVICE_NOT_READY;
    }
    BOOLEAN firstOk = (FirstSlotMask == 0u || FirstSlotMask == STRATA_STORE_SLOT_MASK_A ||
                       FirstSlotMask == STRATA_STORE_SLOT_MASK_B)
                          ? TRUE
                          : FALSE;
    BOOLEAN secondOk = (SecondSlotMask == 0u || SecondSlotMask == STRATA_STORE_SLOT_MASK_A ||
                        SecondSlotMask == STRATA_STORE_SLOT_MASK_B)
                           ? TRUE
                           : FALSE;
    if (!firstOk || !secondOk || (FirstSlotMask == 0u && SecondSlotMask == 0u) ||
        (FirstSlotMask & SecondSlotMask) != 0u) {
        return STATUS_INVALID_PARAMETER;
    }

    ULONG64 safeSeq = (SlotSeq == STRATA_U64_MAX) ? 0ULL : SlotSeq;
    StrataStoreBuildConsumedHeader((STRATA_STORE_SLOT_HEADER *)(PVOID)Binding->BounceBuffer,
                                   safeSeq, StoreGuid);

    if (FirstSlotMask != 0u) {
        ULONG64 firstOff = (FirstSlotMask == STRATA_STORE_SLOT_MASK_A) ? 0ULL : Binding->SlotBytes;
        NTSTATUS status = StrataStoreTransferBounceLocked(Binding, IRP_MJ_WRITE,
                                                          STRATA_STORE_PAGE_SIZE, firstOff);
        if (!NT_SUCCESS(status)) {
            return status;
        }
        status = StrataStoreFlushLocked(Binding);
        if (!NT_SUCCESS(status)) {
            return status;
        }
    }

    if (SecondSlotMask != 0u) {
        ULONG64 secondOff =
            (SecondSlotMask == STRATA_STORE_SLOT_MASK_A) ? 0ULL : Binding->SlotBytes;
        NTSTATUS status = StrataStoreTransferBounceLocked(Binding, IRP_MJ_WRITE,
                                                          STRATA_STORE_PAGE_SIZE, secondOff);
        if (!NT_SUCCESS(status)) {
            return status;
        }
        status = StrataStoreFlushLocked(Binding);
        if (!NT_SUCCESS(status)) {
            return status;
        }
    }

    return STATUS_SUCCESS;
}

_IRQL_requires_(PASSIVE_LEVEL) _Requires_lock_held_(g_Store.Lock) static BOOLEAN
StrataStoreAllPendingConsumedLocked(VOID)
{
    ULONG pendingCount = g_Store.PendingCount;
    if (pendingCount > STRATA_STORE_MAX_VOLUMES) {
        pendingCount = STRATA_STORE_MAX_VOLUMES;
    }
    for (ULONG i = 0u; i < pendingCount; i++) {
        if (!g_Store.PendingConsumed[i]) {
            return FALSE;
        }
    }
    return TRUE;
}

_IRQL_requires_(PASSIVE_LEVEL) _Requires_lock_held_(g_Store.Lock) static VOID
StrataStoreTryMergeVolumeLocked(_Inout_ PSTRATA_VOLUME_CTX Vol)
{
    ULONG pendingCount = g_Store.PendingCount;
    if (pendingCount == 0u) {
        return;
    }
    if (pendingCount > STRATA_STORE_MAX_VOLUMES) {
        pendingCount = STRATA_STORE_MAX_VOLUMES;
    }

    BOOLEAN merged = FALSE;
    ULONG matchIdx = pendingCount;

    StrataLockVolumeState(Vol);
    if (Vol->HasGptPartitionGuid) {
        for (ULONG i = 0u; i < pendingCount; i++) {
            if (!g_Store.PendingConsumed[i] &&
                StrataStoreGuidEquals(g_Store.PendingEntries[i].GptPartitionGuid,
                                      Vol->GptPartitionGuid)) {
                matchIdx = i;
                break;
            }
        }
        if (matchIdx < pendingCount) {
            const STRATA_STORE_VOL_ENTRY *entry = &g_Store.PendingEntries[matchIdx];
            BOOLEAN allZero = ((entry->Flags & STRATA_STORE_VOL_ALL_ZERO) != 0u) ? TRUE : FALSE;
            const STRATA_U8 *bitmapPtr = NULL;
            BOOLEAN payloadOk = TRUE;
            if (!allZero) {
                if (g_Store.PendingPayload == NULL ||
                    entry->BitmapOffset > g_Store.PendingPayloadBytes ||
                    entry->BitmapBytes > (g_Store.PendingPayloadBytes - entry->BitmapOffset)) {
                    payloadOk = FALSE;
                } else {
                    bitmapPtr = g_Store.PendingPayload + entry->BitmapOffset;
                }
            }
            STRATA_BITMAP_STATE *state =
                (STRATA_BITMAP_STATE *)ReadPointerAcquire(&Vol->ActiveState);
            if (payloadOk && state != NULL && ReadAcquire(&Vol->Suppressed) == 0 &&
                ReadAcquire(&Vol->UntrackedWriteObserved) == 0 &&
                state->VolumeSizeBytes == entry->VolumeSizeBytes &&
                StrataCbtMergePersisted(state, entry->BlockCount, entry->CurrentEpochId, bitmapPtr,
                                        entry->BitmapBytes, allZero ? STRATA_TRUE : STRATA_FALSE)) {
                RtlCopyMemory(Vol->ContinuityId, entry->ContinuityId, sizeof(Vol->ContinuityId));
                Vol->PersistedOnBoot = TRUE;
                merged = TRUE;
            }
        }
    }
    StrataUnlockVolumeState(Vol);

    if (matchIdx < pendingCount) {
        g_Store.PendingConsumed[matchIdx] = TRUE;
        if (merged) {
            g_Store.PersistedVolumes++;
            g_Store.LoadedOnBoot = TRUE;
        }
        if (StrataStoreAllPendingConsumedLocked()) {
            StrataStoreFreePendingLocked();
        }
    }
}

_IRQL_requires_(PASSIVE_LEVEL) _Requires_lock_held_(g_Store.Lock) static VOID
StrataStoreMergeAttachedVolumesLocked(VOID)
{
    ULONG64 lastId = 0ULL;
    for (;;) {
        WDFDEVICE batch[STRATA_STORE_VOL_BATCH];
        ULONG count = StrataSnapshotVolumeBatch(&lastId, batch, RTL_NUMBER_OF(batch));
        if (count == 0u) {
            break;
        }

        for (ULONG i = 0u; i < count; i++) {
            StrataStoreTryMergeVolumeLocked(StrataGetVolumeCtx(batch[i]));
            WdfObjectDereference(batch[i]);
        }
    }
}

/*
 * Independently reads both A/B slot headers into preallocated Binding->DirStage (+0 / +4096)
 * via BounceBuffer without short-circuiting Slot B on a Slot A read error.
 */
_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
_Requires_lock_held_(g_Store.Lock) static NTSTATUS
StrataStoreReadBothHeadersLocked(_In_ PSTRATA_STORE_BINDING Binding,
                                 _Always_(_Out_) PNTSTATUS OutStatusA,
                                 _Always_(_Out_) PNTSTATUS OutStatusB)
{
    *OutStatusA = STATUS_DEVICE_NOT_READY;
    *OutStatusB = STATUS_DEVICE_NOT_READY;
    if (!StrataStoreBindingReady(Binding)) {
        return STATUS_DEVICE_NOT_READY;
    }

    RtlZeroMemory(Binding->DirStage, 2u * STRATA_STORE_PAGE_SIZE);

    NTSTATUS statusA =
        StrataStoreTransferBounceLocked(Binding, IRP_MJ_READ, STRATA_STORE_PAGE_SIZE, 0ULL);
    if (NT_SUCCESS(statusA)) {
        RtlCopyMemory(Binding->DirStage, Binding->BounceBuffer, STRATA_STORE_PAGE_SIZE);
    }

    NTSTATUS statusB = StrataStoreTransferBounceLocked(Binding, IRP_MJ_READ, STRATA_STORE_PAGE_SIZE,
                                                       Binding->SlotBytes);
    if (NT_SUCCESS(statusB)) {
        RtlCopyMemory(Binding->DirStage + STRATA_STORE_PAGE_SIZE, Binding->BounceBuffer,
                      STRATA_STORE_PAGE_SIZE);
    }

    *OutStatusA = statusA;
    *OutStatusB = statusB;
    if (!NT_SUCCESS(statusA)) {
        return statusA;
    }
    return statusB;
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
_Requires_lock_held_(g_Store.Lock) static NTSTATUS
StrataStoreInspectBindingHeadersLocked(_In_ PSTRATA_STORE_BINDING Binding,
                                       _In_reads_bytes_(16) const UCHAR ExpectedStoreGuid[16],
                                       _Out_ STRATA_U32 *OutFirstMask,
                                       _Out_ STRATA_U32 *OutSecondMask, _Out_ PULONG64 OutMaxSeq,
                                       _Out_ PLONG OutLastSlot)
{
    *OutFirstMask = 0u;
    *OutSecondMask = 0u;
    *OutMaxSeq = 0ULL;
    *OutLastSlot = -1;

    NTSTATUS statusA = STATUS_UNSUCCESSFUL;
    NTSTATUS statusB = STATUS_UNSUCCESSFUL;
    NTSTATUS status = StrataStoreReadBothHeadersLocked(Binding, &statusA, &statusB);
    if (NT_SUCCESS(status)) {
        const STRATA_STORE_SLOT_HEADER *hdrA =
            (const STRATA_STORE_SLOT_HEADER *)(PVOID)Binding->DirStage;
        const STRATA_STORE_SLOT_HEADER *hdrB =
            (const STRATA_STORE_SLOT_HEADER *)(PVOID)(Binding->DirStage + STRATA_STORE_PAGE_SIZE);
        STRATA_I32 loadSlot = -1;
        STRATA_I32 lastSlot = -1;
        STRATA_U64 maxSeq = 0ULL;
        StrataStoreSelectSlot(hdrA, hdrB, ExpectedStoreGuid, Binding->SlotBytes, &loadSlot,
                              &lastSlot, &maxSeq);
        STRATA_U32 firstMask = 0u;
        STRATA_U32 secondMask = 0u;
        STRATA_U64 planSeq = 0ULL;
        StrataStorePlanConsumedMasks(hdrA, STRATA_TRUE, hdrB, STRATA_TRUE, ExpectedStoreGuid,
                                     Binding->SlotBytes, &firstMask, &secondMask, &planSeq);
        UNREFERENCED_PARAMETER(loadSlot);
        UNREFERENCED_PARAMETER(planSeq);
        *OutFirstMask = firstMask;
        *OutSecondMask = secondMask;
        *OutMaxSeq = maxSeq;
        *OutLastSlot = lastSlot;
    }
    return status;
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
_Requires_lock_held_(g_Store.Lock) static NTSTATUS
StrataStoreInvalidatePlannedLocked(_In_ PSTRATA_STORE_BINDING Binding, _In_ STRATA_U32 FirstMask,
                                   _In_ STRATA_U32 SecondMask, _In_ ULONG64 SlotSeq,
                                   _In_ BOOLEAN ClearOnSuccess)
{
    NTSTATUS invSt = STATUS_SUCCESS;
    if (FirstMask != 0u || SecondMask != 0u) {
        invSt = StrataStoreWriteConsumedOrderedLocked(Binding, FirstMask, SecondMask, SlotSeq,
                                                      g_Global.StorePartitionGuid);
    }
    if (!NT_SUCCESS(invSt)) {
        StrataStoreSetInvalidatedLocked(TRUE);
    } else if (ClearOnSuccess) {
        StrataStoreSetInvalidatedLocked(FALSE);
    }
    return invSt;
}

/*
 * Reads and reconciles A/B slot headers on g_Store.ActiveBinding. Returns a detached
 * binding to retire strictly outside g_Store.Lock if headers could not be read and
 * ordered recovery invalidation could not complete safely.
 */
_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
_Requires_lock_held_(g_Store.Lock) static PSTRATA_STORE_BINDING
StrataStoreReadHeadersAndLoadLocked(_In_ BOOLEAN AllowBootLoad)
{
    PSTRATA_STORE_BINDING binding = g_Store.ActiveBinding;
    if (binding == NULL || !StrataStoreBindingReady(binding)) {
        return NULL;
    }

    NTSTATUS statusA = STATUS_UNSUCCESSFUL;
    NTSTATUS statusB = STATUS_UNSUCCESSFUL;
    NTSTATUS readStatus = StrataStoreReadBothHeadersLocked(binding, &statusA, &statusB);
    STRATA_BOOL readOkA = NT_SUCCESS(statusA) ? STRATA_TRUE : STRATA_FALSE;
    STRATA_BOOL readOkB = NT_SUCCESS(statusB) ? STRATA_TRUE : STRATA_FALSE;

    const STRATA_STORE_SLOT_HEADER *hdrA =
        (const STRATA_STORE_SLOT_HEADER *)(PVOID)binding->DirStage;
    const STRATA_STORE_SLOT_HEADER *hdrB =
        (const STRATA_STORE_SLOT_HEADER *)(PVOID)(binding->DirStage + STRATA_STORE_PAGE_SIZE);

    STRATA_U32 planFirstMask = 0u;
    STRATA_U32 planSecondMask = 0u;
    STRATA_U64 planSeq = 0ULL;
    StrataStorePlanConsumedMasks(hdrA, readOkA, hdrB, readOkB, g_Global.StorePartitionGuid,
                                 binding->SlotBytes, &planFirstMask, &planSecondMask, &planSeq);

    if (!NT_SUCCESS(readStatus)) {
        PSTRATA_STORE_BINDING detached = NULL;
        /*
         * Early in boot, volmgr.sys publishes GUID_DEVINTERFACE_HIDDEN_VOLUME before
         * IOCTL_VOLUME_ONLINE enables raw reads (returning STATUS_INVALID_DEVICE_REQUEST or
         * STATUS_DEVICE_NOT_READY on both slots). Detach transiently without poisoning
         * BootLoadAttempted or StoreInvalidatedByPassthrough; if the store stays unreadable until
         * IOCTL_STRATA_CHECKIN, StrataStoreOnCheckin still fails closed cleanly.
         */
        BOOLEAN transientOffline =
            (AllowBootLoad && !g_Store.BootLoadAttempted && planFirstMask == 0u &&
             ((statusA == STATUS_INVALID_DEVICE_REQUEST &&
               statusB == STATUS_INVALID_DEVICE_REQUEST) ||
              (statusA == STATUS_DEVICE_NOT_READY && statusB == STATUS_DEVICE_NOT_READY)))
                ? TRUE
                : FALSE;
        if (transientOffline) {
            detached = StrataStoreDetachActiveLocked();
            g_Store.LastStatus = readStatus;
            return detached;
        }
        if (AllowBootLoad) {
            g_Store.BootLoadAttempted = TRUE;
        }
        /*
         * If exactly one slot read failed, overwrite + flush the failed slot FIRST (preserving the
         * readable slot's SlotSeq if valid) and touch the readable slot ONLY if that succeeds; if
         * both reads failed or recovery fails, detach without downgrading unknown slots.
         */
        if (planFirstMask != 0u) {
            NTSTATUS invSt = StrataStoreWriteConsumedOrderedLocked(
                binding, planFirstMask, planSecondMask, planSeq, g_Global.StorePartitionGuid);
            if (NT_SUCCESS(invSt)) {
                g_Store.SlotSeq = planSeq;
                g_Store.LastSlot = (planSeq == 0ULL) ? -1 : 1;
                StrataStoreSetInvalidatedLocked(FALSE);
            } else {
                g_Store.SlotSeq = 0ULL;
                g_Store.LastSlot = -1;
                StrataStoreSetInvalidatedLocked(TRUE);
                detached = StrataStoreDetachActiveLocked();
            }
        } else {
            g_Store.SlotSeq = 0ULL;
            g_Store.LastSlot = -1;
            StrataStoreSetInvalidatedLocked(TRUE);
            detached = StrataStoreDetachActiveLocked();
        }
        g_Store.LastStatus = readStatus;
        return detached;
    }

    STRATA_I32 loadSlot = -1;
    STRATA_I32 lastSlot = -1;
    STRATA_U64 maxSeq = 0ULL;
    StrataStoreSelectSlot(hdrA, hdrB, g_Global.StorePartitionGuid, binding->SlotBytes, &loadSlot,
                          &lastSlot, &maxSeq);
    g_Store.SlotSeq = maxSeq;
    g_Store.LastSlot = lastSlot;

    /*
     * Passthrough round-trip guard: evaluated BEFORE AllowBootLoad/BootLoadAttempted so a
     * late-arriving store partition clears any VALID_SHUTDOWN slots lower-SlotSeq-first with
     * per-slot flush before clearing StoreInvalidatedByPassthrough and failing closed to Model 1A.
     */
    if (g_Global.StoreInvalidatedByPassthrough) {
        if (AllowBootLoad) {
            g_Store.BootLoadAttempted = TRUE;
        }
        g_Store.LastStatus = StrataStoreInvalidatePlannedLocked(binding, planFirstMask,
                                                                planSecondMask, planSeq, TRUE);
        return NULL;
    }

    if (!AllowBootLoad || g_Store.BootLoadAttempted) {
        g_Store.LastStatus = StrataStoreInvalidatePlannedLocked(binding, planFirstMask,
                                                                planSecondMask, planSeq, FALSE);
        return NULL;
    }
    g_Store.BootLoadAttempted = TRUE;

    if (loadSlot < 0) {
        g_Store.LastStatus = StrataStoreInvalidatePlannedLocked(binding, planFirstMask,
                                                                planSecondMask, planSeq, FALSE);
        return NULL;
    }

    /* Snapshot winning header fields before DirStage is reused for the Directory read. */
    const STRATA_STORE_SLOT_HEADER *winHdr = (loadSlot == 0) ? hdrA : hdrB;
    ULONG64 slotBase = (loadSlot == 0) ? 0ULL : binding->SlotBytes;
    ULONG winVolumeCount = winHdr->VolumeCount;
    ULONG64 winDirBytes = winHdr->DirectoryBytes;
    ULONG64 winPayloadBytes = winHdr->PayloadBytes;
    UCHAR winPayloadSha256[STRATA_STORE_SHA256_LEN];
    RtlCopyMemory(winPayloadSha256, winHdr->PayloadSha256, sizeof(winPayloadSha256));

    if (winVolumeCount == 0u) {
        g_Store.LastStatus = StrataStoreInvalidatePlannedLocked(binding, planFirstMask,
                                                                planSecondMask, planSeq, FALSE);
        return NULL;
    }

    NTSTATUS status = STATUS_DATA_ERROR;
    PUCHAR payloadBuf = NULL;

    if (winVolumeCount > STRATA_STORE_MAX_VOLUMES || winDirBytes == 0ULL ||
        winDirBytes > STRATA_STORE_MAX_DIR_BYTES) {
        goto FailInvalidate;
    }

    ULONG dirReadLen = (ULONG)winDirBytes;
    status = StrataStoreTransferBounceLocked(binding, IRP_MJ_READ, dirReadLen,
                                             slotBase + STRATA_STORE_PAGE_SIZE);
    if (!NT_SUCCESS(status)) {
        goto FailInvalidate;
    }
    RtlCopyMemory(binding->DirStage, binding->BounceBuffer, dirReadLen);

    if (winPayloadBytes > 0ULL) {
        payloadBuf =
            (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, (SIZE_T)winPayloadBytes, STRATA_POOL_TAG);
        if (payloadBuf == NULL) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto FailInvalidate;
        }

        ULONG64 payloadBase = slotBase + STRATA_STORE_PAGE_SIZE + winDirBytes;
        ULONG64 off = 0ULL;
        while (off < winPayloadBytes) {
            ULONG64 rem = winPayloadBytes - off;
            ULONG chunk =
                (rem < (ULONG64)STRATA_STORE_IO_CHUNK) ? (ULONG)rem : STRATA_STORE_IO_CHUNK;
            status =
                StrataStoreTransferBounceLocked(binding, IRP_MJ_READ, chunk, payloadBase + off);
            if (!NT_SUCCESS(status)) {
                goto FailInvalidate;
            }
            RtlCopyMemory(payloadBuf + off, binding->BounceBuffer, chunk);
            off += chunk;
        }
    }

    if (!StrataStoreVerifyBodySha256(binding->DirStage, winDirBytes, payloadBuf, winPayloadBytes,
                                     winPayloadSha256)) {
        status = STATUS_DATA_ERROR;
        goto FailInvalidate;
    }

    /* Stage parsed past page 0 so WriteConsumedOrderedLocked can reuse BounceBuffer[0..4096). */
    STRATA_STORE_VOL_ENTRY *parsed =
        (STRATA_STORE_VOL_ENTRY *)(PVOID)(binding->BounceBuffer + STRATA_STORE_PAGE_SIZE);
    if (!StrataStoreValidateDirectory(binding->DirStage, winDirBytes, winVolumeCount,
                                      winPayloadBytes, parsed)) {
        status = STATUS_DATA_ERROR;
        goto FailInvalidate;
    }

    /*
     * MANDATORY FAIL-CLOSED BARRIER: synchronously overwrite + flush any dormant lower-SlotSeq
     * VALID_SHUTDOWN slot strictly before overwriting + flushing loadSlot to CONSUMED, BEFORE
     * clearing RESYNC_REQUIRED on any volume. If invalidation fails, abort load completely so
     * every volume stays on Model 1A resync.
     */
    status = StrataStoreWriteConsumedOrderedLocked(binding, planFirstMask, planSecondMask, planSeq,
                                                   g_Global.StorePartitionGuid);
    if (!NT_SUCCESS(status)) {
        if (payloadBuf != NULL) {
            ExFreePoolWithTag(payloadBuf, STRATA_POOL_TAG);
        }
        StrataStoreSetInvalidatedLocked(TRUE);
        g_Store.LastStatus = status;
        return NULL;
    }

    StrataStoreFreePendingLocked();
    RtlCopyMemory(g_Store.PendingEntries, parsed,
                  (SIZE_T)winVolumeCount * sizeof(STRATA_STORE_VOL_ENTRY));
    g_Store.PendingCount = winVolumeCount;
    g_Store.PendingPayload = payloadBuf;
    g_Store.PendingPayloadBytes = winPayloadBytes;
    g_Store.LastStatus = STATUS_SUCCESS;

    StrataStoreMergeAttachedVolumesLocked();
    return NULL;

FailInvalidate:
    if (payloadBuf != NULL) {
        ExFreePoolWithTag(payloadBuf, STRATA_POOL_TAG);
    }
    {
        NTSTATUS invSt = StrataStoreInvalidatePlannedLocked(binding, planFirstMask, planSecondMask,
                                                            planSeq, FALSE);
        g_Store.LastStatus = (NT_SUCCESS(invSt) || !NT_SUCCESS(status)) ? status : invSt;
    }
    return NULL;
}

/*
 * Verifies that neither FileObj->Vpb nor FileObj->DeviceObject->Vpb is mounted by any
 * real filesystem, permitting only unmounted VPBs or Windows' inbox \FileSystem\RAW VPB
 * attached by IopMountVolume when opening a raw partition for data I/O. Captures the
 * non-dereferenced RAW VPB/device pointers only when FileObj->Vpb matches
 * FileObj->DeviceObject->Vpb and is mounted as \FileSystem\RAW (pinned by FileHandle).
 */
_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static BOOLEAN
StrataStoreIsVpbUnmountedOrRaw(_In_ PFILE_OBJECT FileObj, _Out_ PVPB *OutBoundVpb,
                               _Out_ PDEVICE_OBJECT *OutBoundFsDevice)
{
    DECLARE_CONST_UNICODE_STRING(rawFsName, L"\\FileSystem\\RAW");

    *OutBoundVpb = NULL;
    *OutBoundFsDevice = NULL;

    PDEVICE_OBJECT vpbDevs[2] = {NULL, NULL};
    PVPB boundVpb = NULL;
    PDEVICE_OBJECT boundFsDev = NULL;
    BOOLEAN mountedBad = FALSE;
    KIRQL vpbIrql = PASSIVE_LEVEL;

    IoAcquireVpbSpinLock(&vpbIrql);
    PVPB vpbs[2];
    vpbs[0] = FileObj->Vpb;
    /* WDK IoAcquireVpbSpinLock synchronizes DEVICE_OBJECT.Vpb for \FileSystem\RAW verification. */
#pragma warning(suppress : 28175)
    vpbs[1] = (FileObj->DeviceObject != NULL) ? FileObj->DeviceObject->Vpb : NULL;
    for (ULONG i = 0u; i < 2u; i++) {
        PVPB vpb = vpbs[i];
        if (vpb == NULL || (i == 1u && vpb == vpbs[0])) {
            continue;
        }
        if ((vpb->Flags & VPB_MOUNTED) != 0) {
            if (vpb->DeviceObject == NULL) {
                mountedBad = TRUE;
            } else {
                ObReferenceObject(vpb->DeviceObject);
                vpbDevs[i] = vpb->DeviceObject;
            }
        }
    }
    if (vpbs[0] != NULL && vpbs[0] == vpbs[1] && vpbDevs[0] != NULL) {
        boundVpb = vpbs[0];
        boundFsDev = vpbDevs[0];
    }
    IoReleaseVpbSpinLock(vpbIrql);

    BOOLEAN ok = !mountedBad;
    for (ULONG i = 0u; i < 2u; i++) {
        if (vpbDevs[i] != NULL) {
            if (ok) {
                PDRIVER_OBJECT fsDrv = vpbDevs[i]->DriverObject;
                if (fsDrv == NULL) {
                    ok = FALSE;
                } else {
                    union {
                        OBJECT_NAME_INFORMATION Info;
                        UCHAR Raw[256];
                    } nameBuf;
                    ULONG retLen = 0u;
                    RtlZeroMemory(&nameBuf, sizeof(nameBuf));
                    NTSTATUS nameSt =
                        ObQueryNameString(fsDrv, &nameBuf.Info, sizeof(nameBuf), &retLen);
                    if (!NT_SUCCESS(nameSt) ||
                        !RtlEqualUnicodeString(&nameBuf.Info.Name, &rawFsName, TRUE)) {
                        ok = FALSE;
                    }
                }
            }
            ObDereferenceObject(vpbDevs[i]);
        }
    }
    if (ok) {
        *OutBoundVpb = boundVpb;
        *OutBoundFsDevice = boundFsDev;
    }
    return ok;
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataStoreOpenRawDevice(_In_ PCUNICODE_STRING SymLink, _In_ ACCESS_MASK DesiredAccess,
                         _In_ ULONG OpenOptions, _In_ BOOLEAN CheckVpb, _Out_ PHANDLE OutFileHandle,
                         _Outptr_ PFILE_OBJECT *OutFileObject,
                         _Outptr_ PDEVICE_OBJECT *OutDeviceObject, _Out_opt_ PVPB *OutBoundVpb,
                         _Out_opt_ PDEVICE_OBJECT *OutBoundFsDevice)
{
    *OutFileHandle = NULL;
    *OutFileObject = NULL;
    *OutDeviceObject = NULL;
    if (OutBoundVpb != NULL) {
        *OutBoundVpb = NULL;
    }
    if (OutBoundFsDevice != NULL) {
        *OutBoundFsDevice = NULL;
    }

    OBJECT_ATTRIBUTES objAttr;
    InitializeObjectAttributes(&objAttr, (PUNICODE_STRING)SymLink,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    HANDLE hFile = NULL;
    IO_STATUS_BLOCK iosb = {0};
    NTSTATUS status =
        ZwOpenFile(&hFile, DesiredAccess, &objAttr, &iosb,
                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, OpenOptions);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    PFILE_OBJECT fileObj = NULL;
    status = ObReferenceObjectByHandle(hFile, DesiredAccess & ~SYNCHRONIZE, *IoFileObjectType,
                                       KernelMode, (PVOID *)&fileObj, NULL);
    if (!NT_SUCCESS(status)) {
        (VOID) ZwClose(hFile);
        return status;
    }

    if (fileObj == NULL || fileObj->DeviceObject == NULL) {
        StrataStoreReleaseRawHandles(NULL, hFile, fileObj);
        return STATUS_NO_SUCH_DEVICE;
    }

    PVPB boundVpb = NULL;
    PDEVICE_OBJECT boundFsDev = NULL;
    if (CheckVpb && !StrataStoreIsVpbUnmountedOrRaw(fileObj, &boundVpb, &boundFsDev)) {
        StrataStoreReleaseRawHandles(NULL, hFile, fileObj);
        return STATUS_ACCESS_DENIED;
    }

    PDEVICE_OBJECT devObj = IoGetAttachedDeviceReference(fileObj->DeviceObject);
    if (devObj == NULL) {
        StrataStoreReleaseRawHandles(NULL, hFile, fileObj);
        return STATUS_NO_SUCH_DEVICE;
    }

    *OutFileHandle = hFile;
    *OutFileObject = fileObj;
    *OutDeviceObject = devObj;
    if (OutBoundVpb != NULL) {
        *OutBoundVpb = boundVpb;
    }
    if (OutBoundFsDevice != NULL) {
        *OutBoundFsDevice = boundFsDev;
    }
    return STATUS_SUCCESS;
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataStoreVerifyPartitionDevice(_In_ PDEVICE_OBJECT DevObj, _In_ PFILE_OBJECT FileObj,
                                 _In_reads_bytes_(16) const UCHAR ExpectedGuid[16],
                                 _In_ BOOLEAN IsStage2, _Out_ PULONG64 OutPartitionBytes,
                                 _Out_ PULONG64 OutSlotBytes,
                                 _Always_(_Out_opt_) PBOOLEAN OutGuidMatched)
{
    static const UCHAR kStoreTypeGuid[16] = STRATA_CBT_STORE_TYPE_GUID_BYTES;

    *OutPartitionBytes = 0ULL;
    *OutSlotBytes = 0ULL;
    if (OutGuidMatched != NULL) {
        *OutGuidMatched = FALSE;
    }

    if (DevObj->DeviceType != FILE_DEVICE_DISK) {
        return IsStage2 ? STATUS_NOT_SUPPORTED : STATUS_OBJECT_NAME_NOT_FOUND;
    }

    PARTITION_INFORMATION_EX partInfo = {0};
    ULONG_PTR bytes = 0u;
    NTSTATUS status = StrataStoreSendIoctlRaw(DevObj, FileObj, IOCTL_DISK_GET_PARTITION_INFO_EX,
                                              NULL, 0u, &partInfo, sizeof(partInfo), &bytes);
    if (!NT_SUCCESS(status) || bytes < sizeof(partInfo) ||
        partInfo.PartitionStyle != PARTITION_STYLE_GPT ||
        RtlCompareMemory(&partInfo.Gpt.PartitionId, ExpectedGuid, 16u) != 16u) {
        return IsStage2 ? STATUS_DEVICE_REMOVED : STATUS_OBJECT_NAME_NOT_FOUND;
    }

    if (OutGuidMatched != NULL) {
        *OutGuidMatched = TRUE;
    }

    if (RtlCompareMemory(&partInfo.Gpt.PartitionType, kStoreTypeGuid, sizeof(kStoreTypeGuid)) !=
        sizeof(kStoreTypeGuid)) {
        return IsStage2 ? STATUS_DEVICE_REMOVED : STATUS_INVALID_PARAMETER;
    }

    if ((DevObj->Flags & DO_DIRECT_IO) == 0u || DevObj->StackSize <= 0) {
        return STATUS_NOT_SUPPORTED;
    }

    union {
        DISK_GEOMETRY_EX Ex;
        UCHAR Raw[256];
    } geom;
    RtlZeroMemory(&geom, sizeof(geom));
    status = StrataStoreSendIoctlRaw(DevObj, FileObj, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, NULL, 0u,
                                     &geom, sizeof(geom), &bytes);
    if ((!NT_SUCCESS(status) && status != STATUS_BUFFER_OVERFLOW) ||
        bytes < RTL_SIZEOF_THROUGH_FIELD(DISK_GEOMETRY_EX, Geometry) ||
        geom.Ex.Geometry.BytesPerSector == 0u ||
        (STRATA_STORE_PAGE_SIZE % geom.Ex.Geometry.BytesPerSector) != 0u) {
        return STATUS_NOT_SUPPORTED;
    }

    GET_LENGTH_INFORMATION lenInfo = {0};
    status = StrataStoreSendIoctlRaw(DevObj, FileObj, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0u,
                                     &lenInfo, sizeof(lenInfo), &bytes);
    ULONG64 slotBytes = 0ULL;
    if (!NT_SUCCESS(status) || bytes < sizeof(lenInfo) || lenInfo.Length.QuadPart <= 0 ||
        !StrataStoreComputeGeometry((ULONG64)lenInfo.Length.QuadPart, &slotBytes)) {
        return STATUS_INVALID_PARAMETER;
    }

    STORAGE_PROPERTY_QUERY propQuery = {0};
    propQuery.PropertyId = StorageDeviceProperty;
    propQuery.QueryType = PropertyStandardQuery;
    STORAGE_DEVICE_DESCRIPTOR devDesc = {0};
    status = StrataStoreSendIoctlRaw(DevObj, FileObj, IOCTL_STORAGE_QUERY_PROPERTY, &propQuery,
                                     sizeof(propQuery), &devDesc, sizeof(devDesc), &bytes);
    if ((!NT_SUCCESS(status) && status != STATUS_BUFFER_OVERFLOW) ||
        bytes < RTL_SIZEOF_THROUGH_FIELD(STORAGE_DEVICE_DESCRIPTOR, BusType) ||
        !StrataStoreIsAllowedBusDescriptor(&devDesc)) {
        return STATUS_ACCESS_DENIED;
    }

    if (IsStage2) {
        /* volmgr.sys returns STATUS_SUCCESS from IOCTL_VOLUME_IS_OFFLINE while offline at boot. */
        ULONG offlineDummy = 0u;
        NTSTATUS offlineSt =
            StrataStoreSendIoctlRaw(DevObj, FileObj, IOCTL_VOLUME_IS_OFFLINE, NULL, 0u,
                                    &offlineDummy, sizeof(offlineDummy), &bytes);
        if (NT_SUCCESS(offlineSt)) {
            return STATUS_DEVICE_NOT_READY;
        }
    }

    *OutPartitionBytes = (ULONG64)lenInfo.Length.QuadPart;
    *OutSlotBytes = slotBytes;
    return STATUS_SUCCESS;
}

/*
 * Two-stage partition open outside g_Store.Lock:
 * 1. Probe with FILE_READ_ATTRIBUTES | SYNCHRONIZE (avoids IopMountVolume side effects on
 *    unrelated partitions), keeping hProbe open across all Stage 1 IOCTLs.
 * 2. Re-open ONLY the matching store partition with FILE_READ_DATA | FILE_WRITE_DATA |
 *    SYNCHRONIZE, verify both VPB pointers are unmounted or \FileSystem\RAW under the VPB
 *    spinlock, re-verify identity/geometry/sector-size/bus on the R/W handle, and return the
 *    open OBJ_KERNEL_HANDLE alongside FileObject/DeviceObject.
 */
_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataStoreOpenAndVerify(_In_ PCUNICODE_STRING SymLink,
                         _In_reads_bytes_(16) const UCHAR ExpectedGuid[16],
                         _Out_ PHANDLE OutFileHandle, _Outptr_ PFILE_OBJECT *OutFileObject,
                         _Outptr_ PDEVICE_OBJECT *OutDeviceObject, _Out_ PVPB *OutBoundVpb,
                         _Out_ PDEVICE_OBJECT *OutBoundFsDevice, _Out_ PULONG64 OutPartitionBytes,
                         _Out_ PULONG64 OutSlotBytes, _Always_(_Out_) PBOOLEAN OutGuidMatched,
                         _Always_(_Out_) PVOID *OutMatchedPdo)
{
    *OutFileHandle = NULL;
    *OutFileObject = NULL;
    *OutDeviceObject = NULL;
    *OutBoundVpb = NULL;
    *OutBoundFsDevice = NULL;
    *OutPartitionBytes = 0ULL;
    *OutSlotBytes = 0ULL;
    *OutGuidMatched = FALSE;
    *OutMatchedPdo = NULL;

    HANDLE hProbe = NULL;
    PFILE_OBJECT probeFile = NULL;
    PDEVICE_OBJECT probeDev = NULL;
    NTSTATUS status =
        StrataStoreOpenRawDevice(SymLink, FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                 FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, FALSE,
                                 &hProbe, &probeFile, &probeDev, NULL, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    ULONG64 partBytes = 0ULL;
    ULONG64 slotBytes = 0ULL;
    status = StrataStoreVerifyPartitionDevice(probeDev, probeFile, ExpectedGuid, FALSE, &partBytes,
                                              &slotBytes, OutGuidMatched);
    if (*OutGuidMatched) {
        *OutMatchedPdo = (PVOID)probeFile->DeviceObject;
    }
    StrataStoreReleaseRawHandles(probeDev, hProbe, probeFile);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    HANDLE hFile = NULL;
    PFILE_OBJECT fileObj = NULL;
    PDEVICE_OBJECT devObj = NULL;
    PVPB boundVpb = NULL;
    PDEVICE_OBJECT boundFsDev = NULL;
    status = StrataStoreOpenRawDevice(SymLink, FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE,
                                      FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
                                          FILE_NO_INTERMEDIATE_BUFFERING,
                                      TRUE, &hFile, &fileObj, &devObj, &boundVpb, &boundFsDev);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = StrataStoreVerifyPartitionDevice(devObj, fileObj, ExpectedGuid, TRUE, &partBytes,
                                              &slotBytes, NULL);
    if (!NT_SUCCESS(status)) {
        StrataStoreReleaseRawHandles(devObj, hFile, fileObj);
        return status;
    }

    *OutFileHandle = hFile;
    *OutFileObject = fileObj;
    *OutDeviceObject = devObj;
    *OutBoundVpb = boundVpb;
    *OutBoundFsDevice = boundFsDev;
    *OutPartitionBytes = partBytes;
    *OutSlotBytes = slotBytes;
    *OutMatchedPdo = (PVOID)fileObj->DeviceObject;
    return STATUS_SUCCESS;
}

/*
 * Scans ALL hidden and non-hidden volume interfaces strictly outside g_Store.Lock,
 * rejects duplicate distinct-PDO GPT PartitionId matches with STATUS_OBJECT_NAME_COLLISION,
 * allocates all LastChanceShutdown buffers/IRP/MDLs, and registers target PnP callbacks.
 */
_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataStorePrepareBinding(_In_reads_bytes_(16) const UCHAR TargetGuid[16],
                          _Outptr_ PSTRATA_STORE_BINDING *OutBinding,
                          _Outptr_ PVOID *OutNotifyEntry)
{
    *OutBinding = NULL;
    *OutNotifyEntry = NULL;

    if (g_Global.PassthroughMode || ReadAcquire(&g_Store.Unloading) != 0 ||
        ReadAcquire(&g_Global.ShuttingDown) != 0) {
        return STATUS_DEVICE_NOT_READY;
    }

    HANDLE matchedHandle = NULL;
    PFILE_OBJECT matchedFile = NULL;
    PDEVICE_OBJECT matchedDev = NULL;
    PVPB matchedBoundVpb = NULL;
    PDEVICE_OBJECT matchedBoundFsDev = NULL;
    PVOID matchedPdo = NULL;
    ULONG64 partBytes = 0ULL;
    ULONG64 slotBytes = 0ULL;
    ULONG guidMatches = 0u;
    NTSTATUS findStatus = STATUS_OBJECT_NAME_NOT_FOUND;
    BOOLEAN collision = FALSE;

    for (ULONG ifaceIdx = 0u; ifaceIdx < STRATA_STORE_IFACE_COUNT && !collision; ifaceIdx++) {
        PWSTR symList = NULL;
        NTSTATUS listSt = IoGetDeviceInterfaces(kStoreInterfaceGuids[ifaceIdx], NULL, 0u, &symList);
        if (!NT_SUCCESS(listSt) || symList == NULL) {
            continue;
        }

        for (PWSTR cur = symList; *cur != L'\0'; cur += wcslen(cur) + 1u) {
            UNICODE_STRING sym;
            RtlInitUnicodeString(&sym, cur);
            HANDLE candHandle = NULL;
            PFILE_OBJECT candFile = NULL;
            PDEVICE_OBJECT candDev = NULL;
            PVPB candBoundVpb = NULL;
            PDEVICE_OBJECT candBoundFsDev = NULL;
            ULONG64 candPartBytes = 0ULL;
            ULONG64 candSlotBytes = 0ULL;
            BOOLEAN guidMatched = FALSE;
            PVOID candPdo = NULL;

            NTSTATUS st = StrataStoreOpenAndVerify(
                &sym, TargetGuid, &candHandle, &candFile, &candDev, &candBoundVpb, &candBoundFsDev,
                &candPartBytes, &candSlotBytes, &guidMatched, &candPdo);
            if (guidMatched) {
                /* Same live PDO exposed across both interface classes is not a GUID collision. */
                if (matchedFile != NULL && candPdo != NULL && candPdo == matchedPdo) {
                    if (NT_SUCCESS(st)) {
                        StrataStoreReleaseRawHandles(candDev, candHandle, candFile);
                    }
                    continue;
                }
                guidMatches++;
                if (guidMatches > 1u) {
                    if (NT_SUCCESS(st)) {
                        StrataStoreReleaseRawHandles(candDev, candHandle, candFile);
                    }
                    StrataStoreReleaseRawHandles(matchedDev, matchedHandle, matchedFile);
                    matchedDev = NULL;
                    matchedHandle = NULL;
                    matchedFile = NULL;
                    matchedBoundVpb = NULL;
                    matchedBoundFsDev = NULL;
                    matchedPdo = NULL;
                    findStatus = STATUS_OBJECT_NAME_COLLISION;
                    collision = TRUE;
                    break;
                }
                if (NT_SUCCESS(st)) {
                    matchedHandle = candHandle;
                    matchedFile = candFile;
                    matchedDev = candDev;
                    matchedBoundVpb = candBoundVpb;
                    matchedBoundFsDev = candBoundFsDev;
                    matchedPdo = candPdo;
                    partBytes = candPartBytes;
                    slotBytes = candSlotBytes;
                    findStatus = STATUS_SUCCESS;
                } else {
                    findStatus = st;
                }
            } else if (NT_SUCCESS(st)) {
                StrataStoreReleaseRawHandles(candDev, candHandle, candFile);
            }
        }
        ExFreePoolWithTag(symList, 0u);
    }

    if (!NT_SUCCESS(findStatus) || matchedHandle == NULL || matchedFile == NULL ||
        matchedDev == NULL) {
        StrataStoreReleaseRawHandles(matchedDev, matchedHandle, matchedFile);
        return NT_SUCCESS(findStatus) ? STATUS_OBJECT_NAME_NOT_FOUND : findStatus;
    }

    PSTRATA_STORE_BINDING binding = (PSTRATA_STORE_BINDING)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(STRATA_STORE_BINDING), STRATA_POOL_TAG);
    if (binding == NULL) {
        StrataStoreReleaseRawHandles(matchedDev, matchedHandle, matchedFile);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(binding, sizeof(*binding));

    InitializeListHead(&binding->ListEntry);
    binding->BindGen = (ULONG64)InterlockedIncrement64(&g_Store.NextBindGen);
    binding->State = STRATA_BINDING_CREATING;
    binding->FileHandle = matchedHandle;
    binding->FileObject = matchedFile;
    binding->DeviceObject = matchedDev;
    binding->BoundVpb = matchedBoundVpb;
    binding->BoundFsDevice = matchedBoundFsDev;
    binding->PartitionBytes = partBytes;
    binding->SlotBytes = slotBytes;

    binding->BounceBuffer = (PUCHAR)ExAllocatePool2(
        POOL_FLAG_NON_PAGED | POOL_FLAG_CACHE_ALIGNED,
        STRATA_STORE_IO_CHUNK + STRATA_STORE_MAX_DIR_BYTES, STRATA_POOL_TAG);
    if (binding->BounceBuffer == NULL) {
        StrataStoreRetireBinding(binding);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    binding->DirStage = binding->BounceBuffer + STRATA_STORE_IO_CHUNK;

    binding->ShutdownIrp = IoAllocateIrp(matchedDev->StackSize, FALSE);
    binding->ShutdownMdl =
        IoAllocateMdl(binding->BounceBuffer, STRATA_STORE_IO_CHUNK, FALSE, FALSE, NULL);
    binding->ShutdownPartialMdl =
        IoAllocateMdl(binding->BounceBuffer, STRATA_STORE_IO_CHUNK, FALSE, FALSE, NULL);
    if (binding->ShutdownIrp == NULL || binding->ShutdownMdl == NULL ||
        binding->ShutdownPartialMdl == NULL) {
        StrataStoreRetireBinding(binding);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    MmBuildMdlForNonPagedPool(binding->ShutdownMdl);

    PVOID notifyEntry = NULL;
    NTSTATUS status = IoRegisterPlugPlayNotification(
        EventCategoryTargetDeviceChange, 0u, matchedFile, g_Store.DriverObject,
        StrataStoreTargetChangeCallback, binding, &notifyEntry);
    if (!NT_SUCCESS(status) || notifyEntry == NULL) {
        StrataStoreRetireBinding(binding);
        return NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
    }

    *OutBinding = binding;
    *OutNotifyEntry = notifyEntry;
    return STATUS_SUCCESS;
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataStoreScanAndBind(_In_reads_bytes_(16) const UCHAR TargetGuid[16], _In_ BOOLEAN AllowBootLoad)
{
    PSTRATA_STORE_BINDING newBinding = NULL;
    PVOID newNotify = NULL;
    NTSTATUS status = StrataStorePrepareBinding(TargetGuid, &newBinding, &newNotify);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    PSTRATA_STORE_BINDING retireBinding = NULL;
    StrataLockStore();
    newBinding->NotifyEntry = newNotify;

    if (ReadAcquire(&g_Store.Unloading) != 0 || ReadAcquire(&g_Global.ShuttingDown) != 0 ||
        g_Global.PassthroughMode) {
        newBinding->Removed = TRUE;
        newBinding->State = STRATA_BINDING_RETIRING;
        retireBinding = newBinding;
        status = STATUS_DEVICE_NOT_READY;
    } else if (!StrataStoreBindingReady(newBinding)) {
        newBinding->State = STRATA_BINDING_RETIRING;
        retireBinding = newBinding;
        status = STATUS_DEVICE_REMOVED;
    } else if (!g_Global.StoreConfigured ||
               !StrataStoreGuidEquals(g_Global.StorePartitionGuid, TargetGuid)) {
        newBinding->Removed = TRUE;
        newBinding->State = STRATA_BINDING_RETIRING;
        retireBinding = newBinding;
        status = STATUS_OBJECT_NAME_NOT_FOUND;
    } else if (g_Store.ActiveBinding != NULL) {
        /* Another thread bound the store while we were scanning outside StoreLock. */
        newBinding->Removed = TRUE;
        newBinding->State = STRATA_BINDING_RETIRING;
        retireBinding = newBinding;
        status = STATUS_SUCCESS;
    } else {
        newBinding->State = STRATA_BINDING_ACTIVE;
        g_Store.ActiveBinding = newBinding;
        retireBinding = StrataStoreReadHeadersAndLoadLocked(AllowBootLoad);
        status = (retireBinding != NULL) ? g_Store.LastStatus : STATUS_SUCCESS;
    }
    StrataUnlockStore();

    if (retireBinding != NULL) {
        StrataStoreRetireBinding(retireBinding);
    }
    return status;
}

_IRQL_requires_(PASSIVE_LEVEL) static VOID StrataStoreTryAutoBind(VOID)
{
    if (g_Global.PassthroughMode || ReadAcquire(&g_Store.Unloading) != 0 ||
        ReadAcquire(&g_Global.ShuttingDown) != 0) {
        return;
    }

    UCHAR targetGuid[16] = {0};
    BOOLEAN shouldScan = FALSE;
    StrataLockStore();
    if (g_Global.StoreConfigured && g_Store.ActiveBinding == NULL &&
        ReadAcquire(&g_Store.Unloading) == 0 && ReadAcquire(&g_Global.ShuttingDown) == 0) {
        RtlCopyMemory(targetGuid, g_Global.StorePartitionGuid, sizeof(targetGuid));
        shouldScan = TRUE;
    }
    StrataUnlockStore();

    if (shouldScan) {
        NTSTATUS st = StrataStoreScanAndBind(targetGuid, TRUE);
        if (!NT_SUCCESS(st) && st != STATUS_OBJECT_NAME_NOT_FOUND) {
            StrataLockStore();
            if (g_Store.ActiveBinding == NULL && g_Global.StoreConfigured &&
                StrataStoreGuidEquals(g_Global.StorePartitionGuid, targetGuid)) {
                g_Store.LastStatus = st;
            }
            StrataUnlockStore();
        }
    }
}

_Use_decl_annotations_ static VOID StrataStoreProbeWorkItem(WDFWORKITEM WorkItem)
{
    UNREFERENCED_PARAMETER(WorkItem);
    InterlockedExchange(&g_Store.ProbePending, 0);
    StrataStoreTryAutoBind();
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
    if (StrataGuidsMatch(&note->Event, &kGuidDeviceInterfaceArrival)) {
        StrataStoreScheduleProbe();
    }
    return STATUS_SUCCESS;
}

_IRQL_requires_(PASSIVE_LEVEL) _Requires_lock_held_(g_Store.Lock) static VOID
StrataStoreDetachHandlesLocked(_Inout_ PSTRATA_STORE_BINDING Binding,
                               _Out_ PDEVICE_OBJECT *OutDevObj, _Out_ PHANDLE OutFileHandle,
                               _Out_ PFILE_OBJECT *OutFileObj)
{
    Binding->Removed = TRUE;
    *OutDevObj = Binding->DeviceObject;
    Binding->DeviceObject = NULL;
    *OutFileHandle = Binding->FileHandle;
    Binding->FileHandle = NULL;
    *OutFileObj = Binding->FileObject;
    Binding->FileObject = NULL;
    Binding->BoundVpb = NULL;
    Binding->BoundFsDevice = NULL;

    if (Binding->State == STRATA_BINDING_ACTIVE && g_Store.ActiveBinding == Binding &&
        g_Store.ActiveBinding->BindGen == Binding->BindGen) {
        g_Store.ActiveBinding = NULL;
        StrataStoreFreePendingLocked();
    }
}

_Use_decl_annotations_ static NTSTATUS StrataStoreTargetChangeCallback(PVOID NotificationStructure,
                                                                       PVOID Context)
{
    if (NotificationStructure == NULL || Context == NULL) {
        return STATUS_SUCCESS;
    }

    const TARGET_DEVICE_REMOVAL_NOTIFICATION *note =
        (const TARGET_DEVICE_REMOVAL_NOTIFICATION *)NotificationStructure;
    PSTRATA_STORE_BINDING binding = (PSTRATA_STORE_BINDING)Context;

    BOOLEAN isQueryRemove = StrataGuidsMatch(&note->Event, &kGuidTargetDeviceQueryRemove);
    BOOLEAN isRemoveCancelled = StrataGuidsMatch(&note->Event, &kGuidTargetDeviceRemoveCancelled);
    BOOLEAN isRemoveComplete = StrataGuidsMatch(&note->Event, &kGuidTargetDeviceRemoveComplete);
    if (!isQueryRemove && !isRemoveCancelled && !isRemoveComplete) {
        return STATUS_SUCCESS;
    }

    HANDLE handleToClose = NULL;
    PFILE_OBJECT fileToDeref = NULL;
    PDEVICE_OBJECT devToDeref = NULL;
    BOOLEAN enqueueUnreg = FALSE;
    BOOLEAN scheduleProbe = FALSE;

    StrataLockStore();
    if (binding->State != STRATA_BINDING_RETIRING) {
        if (isQueryRemove) {
            /*
             * Release DeviceObject/FileHandle/FileObject synchronously outside g_Store.Lock before
             * returning from QUERY_REMOVE, keeping NotifyEntry registered on PendingRemoveList
             * until REMOVE_COMPLETE or REMOVE_CANCELLED arrives.
             */
            StrataStoreDetachHandlesLocked(binding, &devToDeref, &handleToClose, &fileToDeref);
            if (binding->State == STRATA_BINDING_ACTIVE) {
                binding->State = STRATA_BINDING_PENDING_REMOVE;
                InsertTailList(&g_Store.PendingRemoveList, &binding->ListEntry);
            }
        } else if (isRemoveComplete) {
            StrataStoreDetachHandlesLocked(binding, &devToDeref, &handleToClose, &fileToDeref);
            if (binding->State == STRATA_BINDING_ACTIVE) {
                binding->State = STRATA_BINDING_RETIRING;
                InsertTailList(&g_Store.UnregisterList, &binding->ListEntry);
                enqueueUnreg = TRUE;
            } else if (binding->State == STRATA_BINDING_PENDING_REMOVE) {
                RemoveEntryList(&binding->ListEntry);
                InitializeListHead(&binding->ListEntry);
                binding->State = STRATA_BINDING_RETIRING;
                InsertTailList(&g_Store.UnregisterList, &binding->ListEntry);
                enqueueUnreg = TRUE;
            }
        } else if (isRemoveCancelled) {
            /*
             * Another driver vetoed QUERY_REMOVE after we released our handle: retire the closed
             * binding asynchronously and re-probe so the partition re-binds with a fresh BindGen.
             */
            if (binding->State == STRATA_BINDING_PENDING_REMOVE) {
                RemoveEntryList(&binding->ListEntry);
                InitializeListHead(&binding->ListEntry);
                binding->State = STRATA_BINDING_RETIRING;
                InsertTailList(&g_Store.UnregisterList, &binding->ListEntry);
                enqueueUnreg = TRUE;
                scheduleProbe = TRUE;
            } else if (binding->State == STRATA_BINDING_CREATING && binding->Removed) {
                scheduleProbe = TRUE;
            }
        }
    }
    StrataUnlockStore();

    StrataStoreReleaseRawHandles(devToDeref, handleToClose, fileToDeref);
    if (enqueueUnreg && ReadAcquire(&g_Store.Unloading) == 0 &&
        g_Store.UnregisterTargetWorkItem != NULL) {
        WdfWorkItemEnqueue(g_Store.UnregisterTargetWorkItem);
    }
    if (scheduleProbe) {
        StrataStoreScheduleProbe();
    }
    return STATUS_SUCCESS;
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataStoreEnsureInterfaceNotify(VOID)
{
    if (g_Global.PassthroughMode || ReadAcquire(&g_Store.Unloading) != 0 ||
        ReadAcquire(&g_Global.ShuttingDown) != 0) {
        return STATUS_SUCCESS;
    }

    NTSTATUS firstErr = STATUS_SUCCESS;
    for (ULONG i = 0u; i < STRATA_STORE_IFACE_COUNT; i++) {
        StrataLockStore();
        BOOLEAN shouldReg = (g_Store.InterfaceNotifyEntries[i] == NULL) &&
                            g_Global.StoreConfigured && ReadAcquire(&g_Store.Unloading) == 0 &&
                            ReadAcquire(&g_Global.ShuttingDown) == 0;
        StrataUnlockStore();
        if (!shouldReg) {
            continue;
        }

        PVOID notifyEntry = NULL;
        NTSTATUS status = IoRegisterPlugPlayNotification(
            EventCategoryDeviceInterfaceChange,
            PNPNOTIFY_DEVICE_INTERFACE_INCLUDE_EXISTING_INTERFACES, (PVOID)kStoreInterfaceGuids[i],
            g_Store.DriverObject, StrataStoreInterfaceCallback, NULL, &notifyEntry);
        if (!NT_SUCCESS(status) || notifyEntry == NULL) {
            if (NT_SUCCESS(firstErr)) {
                firstErr = NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
            }
            continue;
        }

        PVOID redundant = NULL;
        StrataLockStore();
        if (g_Store.InterfaceNotifyEntries[i] == NULL && g_Global.StoreConfigured &&
            !g_Global.PassthroughMode && ReadAcquire(&g_Store.Unloading) == 0 &&
            ReadAcquire(&g_Global.ShuttingDown) == 0) {
            g_Store.InterfaceNotifyEntries[i] = notifyEntry;
        } else {
            redundant = notifyEntry;
        }
        StrataUnlockStore();

        if (redundant != NULL) {
            (VOID) IoUnregisterPlugPlayNotificationEx(redundant);
        }
    }
    return firstErr;
}

_Use_decl_annotations_ VOID StrataStoreInit(PDRIVER_OBJECT DriverObject, WDFDEVICE ControlDevice)
{
    RtlZeroMemory(&g_Store, sizeof(g_Store));
    KeInitializeMutex(&g_Store.Lock, 0u);
    KeInitializeSpinLock(&g_Store.PostShutdownIrpLock);
    g_Store.LockInitialized = TRUE;
    InitializeListHead(&g_Store.PendingRemoveList);
    InitializeListHead(&g_Store.UnregisterList);
    InitializeListHead(&g_Store.PostShutdownIrpList);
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
        g_Store.LastStatus = status;
        return;
    }

    WDF_WORKITEM_CONFIG_INIT(&wiCfg, StrataStoreUnregisterWorkItem);
    wiCfg.AutomaticSerialization = FALSE;
    WDF_OBJECT_ATTRIBUTES_INIT(&wiAttrs);
    wiAttrs.ParentObject = ControlDevice;
    status = WdfWorkItemCreate(&wiCfg, &wiAttrs, &g_Store.UnregisterTargetWorkItem);
    if (!NT_SUCCESS(status)) {
        g_Store.LastStatus = status;
        return;
    }

    /* Preallocated at boot so > PASSIVE_LEVEL post-shutdown invalidation never allocates pool. */
    WDF_WORKITEM_CONFIG_INIT(&wiCfg, StrataStorePostShutdownWorkItem);
    wiCfg.AutomaticSerialization = FALSE;
    WDF_OBJECT_ATTRIBUTES_INIT(&wiAttrs);
    wiAttrs.ParentObject = ControlDevice;
    status = WdfWorkItemCreate(&wiCfg, &wiAttrs, &g_Store.PostShutdownWorkItem);
    if (!NT_SUCCESS(status)) {
        g_Store.LastStatus = status;
        return;
    }

    g_Store.Initialized = TRUE;

    /* Zero raw disk I/O or PnP partition binding while in passthrough mode. */
    if (!g_Global.PassthroughMode && g_Global.StoreConfigured) {
        status = StrataStoreEnsureInterfaceNotify();
        if (!NT_SUCCESS(status)) {
            StrataLockStore();
            g_Store.LastStatus = status;
            StrataUnlockStore();
        }
    }
}

_Use_decl_annotations_ VOID StrataStoreUnload(VOID)
{
    if (!g_Store.Initialized) {
        return;
    }

    WriteRelease(&g_Store.Unloading, 1);
    /* Synchronize Unloading = 1 with any > PASSIVE_LEVEL writer inside PostShutdownIrpLock. */
    KIRQL oldIrql = PASSIVE_LEVEL;
    KeAcquireSpinLock(&g_Store.PostShutdownIrpLock, &oldIrql);
    KeReleaseSpinLock(&g_Store.PostShutdownIrpLock, oldIrql);

    PVOID ifaceNotifies[STRATA_STORE_IFACE_COUNT] = {NULL, NULL};
    StrataLockStore();
    for (ULONG i = 0u; i < STRATA_STORE_IFACE_COUNT; i++) {
        ifaceNotifies[i] = g_Store.InterfaceNotifyEntries[i];
        g_Store.InterfaceNotifyEntries[i] = NULL;
    }
    StrataUnlockStore();

    for (ULONG i = 0u; i < STRATA_STORE_IFACE_COUNT; i++) {
        if (ifaceNotifies[i] != NULL) {
            (VOID) IoUnregisterPlugPlayNotificationEx(ifaceNotifies[i]);
        }
    }
    if (g_Store.ProbeWorkItem != NULL) {
        WdfWorkItemFlush(g_Store.ProbeWorkItem);
    }
    if (g_Store.PostShutdownWorkItem != NULL) {
        WdfWorkItemFlush(g_Store.PostShutdownWorkItem);
    }

    LIST_ENTRY toRetire;
    InitializeListHead(&toRetire);

    StrataLockStore();
    PSTRATA_STORE_BINDING active = StrataStoreDetachActiveLocked();
    if (active != NULL) {
        InsertTailList(&toRetire, &active->ListEntry);
    }
    StrataStoreDetachPendingRemoveListLocked(&toRetire);
    StrataUnlockStore();

    StrataStoreRetireList(&toRetire);
    /* Drain UnregisterList before flushing work items so all target callbacks finish first. */
    StrataStoreDrainUnregisterList();
    if (g_Store.UnregisterTargetWorkItem != NULL) {
        WdfWorkItemFlush(g_Store.UnregisterTargetWorkItem);
    }
    if (g_Store.ProbeWorkItem != NULL) {
        WdfWorkItemFlush(g_Store.ProbeWorkItem);
    }
    if (g_Store.PostShutdownWorkItem != NULL) {
        WdfWorkItemFlush(g_Store.PostShutdownWorkItem);
    }
}

_Use_decl_annotations_ VOID StrataStoreFillInfo(STRATA_DRIVER_INFO_OUT *Out)
{
    if (!g_Store.Initialized) {
        if (g_Global.StoreConfigured) {
            Out->DriverFlags |= STRATA_DRV_FLAG_STORE_CONFIGURED;
            RtlCopyMemory(Out->StorePartitionGuid, g_Global.StorePartitionGuid,
                          sizeof(Out->StorePartitionGuid));
        }
        Out->StoreLastStatus = (STRATA_U32)g_Store.LastStatus;
        return;
    }

    StrataLockStore();
    if (g_Global.StoreConfigured) {
        Out->DriverFlags |= STRATA_DRV_FLAG_STORE_CONFIGURED;
        RtlCopyMemory(Out->StorePartitionGuid, g_Global.StorePartitionGuid,
                      sizeof(Out->StorePartitionGuid));
    }
    if (g_Store.ActiveBinding != NULL) {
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
    if (!g_Store.Initialized || g_Global.PassthroughMode) {
        return;
    }

    StrataLockStore();
    StrataStoreTryMergeVolumeLocked(Vol);
    StrataUnlockStore();
}

_Use_decl_annotations_ NTSTATUS StrataStoreOnCheckin(VOID)
{
    if (!g_Store.LockInitialized) {
        return g_Global.StoreConfigured ? STATUS_INVALID_DEVICE_STATE : STATUS_SUCCESS;
    }

    if (g_Store.Initialized && !g_Global.PassthroughMode) {
        StrataStoreTryAutoBind();
    }

    NTSTATUS status = STATUS_SUCCESS;
    StrataLockStore();
    if (ReadAcquire(&g_Global.ShuttingDown) != 0) {
        status = STATUS_SHUTDOWN_IN_PROGRESS;
    } else if (!g_Store.Initialized || g_Global.PassthroughMode) {
        if (g_Global.StoreConfigured) {
            status = StrataStorePersistInvalidatedLocked(TRUE);
        }
    } else {
        /* Close the boot-load window on checkin so a later hot-plug cannot load stale slots. */
        g_Store.BootLoadAttempted = TRUE;
        /* Discard any unconsumed boot-time entries once strata-svc has started. */
        StrataStoreFreePendingLocked();
        if (g_Global.StoreConfigured &&
            (g_Store.ActiveBinding == NULL || g_Global.StoreInvalidatedByPassthrough)) {
            status = StrataStorePersistInvalidatedLocked(TRUE);
        }
    }
    StrataUnlockStore();
    return status;
}

_Use_decl_annotations_ NTSTATUS StrataStoreSyncInvalidatedRegistry(VOID)
{
    if (!g_Store.LockInitialized) {
        return g_Global.StoreConfigured ? STATUS_INVALID_DEVICE_STATE : STATUS_SUCCESS;
    }

    NTSTATUS status = STATUS_SUCCESS;
    StrataLockStore();
    if (ReadAcquire(&g_Global.ShuttingDown) != 0) {
        status = STATUS_SHUTDOWN_IN_PROGRESS;
    } else if (!g_Store.Initialized || g_Global.PassthroughMode) {
        if (g_Global.StoreConfigured) {
            status = StrataStorePersistInvalidatedLocked(TRUE);
        } else {
            WriteRelease(&g_Global.StoreInvalidatedRegDirty, 0);
        }
    } else if (g_Global.StoreConfigured) {
        if (g_Global.StoreInvalidatedByPassthrough) {
            status = StrataStorePersistInvalidatedLocked(TRUE);
        } else if (ReadAcquire(&g_Global.StoreInvalidatedRegDirty) != 0) {
            /* Clearing StoreInvalidatedByPassthrough=0 is best-effort/fail-closed. */
            StrataStoreSetInvalidatedLocked(FALSE);
        }
    } else if (ReadAcquire(&g_Global.StoreInvalidatedRegDirty) != 0) {
        WriteRelease(&g_Global.StoreInvalidatedRegDirty, 0);
    }
    StrataUnlockStore();
    return status;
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
    if (ReadAcquire(&g_Global.ShuttingDown) != 0) {
        return STATUS_SHUTDOWN_IN_PROGRESS;
    }

    NTSTATUS status = STATUS_INVALID_PARAMETER;

    switch (In->Action) {
    case STRATA_STORE_ACTION_CONFIGURE: {
        if (StrataStoreGuidIsZero(In->StorePartitionGuid)) {
            return STATUS_INVALID_PARAMETER;
        }

        if (g_Global.PassthroughMode) {
            StrataLockStore();
            if (ReadAcquire(&g_Global.ShuttingDown) != 0) {
                status = STATUS_SHUTDOWN_IN_PROGRESS;
            } else {
                /* Zero raw disk I/O in passthrough; next tracking boot invalidates & binds. */
                status = StrataWriteStorePartitionGuid(In->StorePartitionGuid, 1u);
                if (NT_SUCCESS(status)) {
                    RtlCopyMemory(g_Global.StorePartitionGuid, In->StorePartitionGuid, 16u);
                    g_Global.StoreConfigured = TRUE;
                    g_Global.StoreInvalidatedByPassthrough = TRUE;
                    WriteRelease(&g_Global.StoreInvalidatedRegDirty, 0);
                    g_Store.LastStatus = STATUS_SUCCESS;
                }
            }
            StrataUnlockStore();
            return status;
        }

        /* Verify and bind the new partition BEFORE touching the old binding or registry. */
        PSTRATA_STORE_BINDING newBinding = NULL;
        PVOID newNotify = NULL;
        status = StrataStorePrepareBinding(In->StorePartitionGuid, &newBinding, &newNotify);
        if (!NT_SUCCESS(status)) {
            StrataLockStore();
            g_Store.LastStatus = status;
            StrataUnlockStore();
            return status;
        }

        PSTRATA_STORE_BINDING retireBinding = NULL;
        StrataLockStore();
        newBinding->NotifyEntry = newNotify;

        if (ReadAcquire(&g_Store.Unloading) != 0 || ReadAcquire(&g_Global.ShuttingDown) != 0) {
            status = STATUS_SHUTDOWN_IN_PROGRESS;
        } else if (!StrataStoreBindingReady(newBinding)) {
            status = STATUS_DEVICE_REMOVED;
        } else {
            STRATA_U32 newFirstMask = 0u;
            STRATA_U32 newSecondMask = 0u;
            ULONG64 newSlotSeq = 0ULL;
            LONG newLastSlot = -1;
            status = StrataStoreInspectBindingHeadersLocked(newBinding, In->StorePartitionGuid,
                                                            &newFirstMask, &newSecondMask,
                                                            &newSlotSeq, &newLastSlot);
            if (NT_SUCCESS(status) && (newFirstMask != 0u || newSecondMask != 0u)) {
                /*
                 * Clear any winning or dormant VALID_SHUTDOWN slots lower-SlotSeq-first with
                 * per-slot flush before clearing StoreInvalidatedByPassthrough = 0 in registry.
                 */
                status = StrataStoreWriteConsumedOrderedLocked(
                    newBinding, newFirstMask, newSecondMask, newSlotSeq, In->StorePartitionGuid);
            }
            if (NT_SUCCESS(status)) {
                status = StrataWriteStorePartitionGuid(In->StorePartitionGuid, 0u);
            }
            if (NT_SUCCESS(status)) {
                NTSTATUS oldInvStatus = STATUS_SUCCESS;
                if (g_Store.ActiveBinding != NULL) {
                    if (g_Global.StoreInvalidatedByPassthrough &&
                        !StrataStoreGuidEquals(g_Global.StorePartitionGuid,
                                               In->StorePartitionGuid)) {
                        STRATA_U32 oldFirstMask = 0u;
                        STRATA_U32 oldSecondMask = 0u;
                        StrataStoreOrderNonLastFirst(g_Store.LastSlot, &oldFirstMask,
                                                     &oldSecondMask);
                        oldInvStatus = StrataStoreWriteConsumedOrderedLocked(
                            g_Store.ActiveBinding, oldFirstMask, oldSecondMask, g_Store.SlotSeq,
                            g_Global.StorePartitionGuid);
                    }
                    retireBinding = StrataStoreDetachActiveLocked();
                }
                newBinding->State = STRATA_BINDING_ACTIVE;
                g_Store.ActiveBinding = newBinding;
                RtlCopyMemory(g_Global.StorePartitionGuid, In->StorePartitionGuid, 16u);
                g_Global.StoreConfigured = TRUE;
                g_Global.StoreInvalidatedByPassthrough = FALSE;
                WriteRelease(&g_Global.StoreInvalidatedRegDirty, 0);
                g_Store.BootLoadAttempted = TRUE;
                g_Store.SlotSeq = newSlotSeq;
                g_Store.LastSlot = newLastSlot;
                StrataStoreFreePendingLocked();
                g_Store.LastStatus = NT_SUCCESS(oldInvStatus) ? STATUS_SUCCESS : oldInvStatus;
            }
        }

        if (!NT_SUCCESS(status)) {
            /* Preserve prior RAM binding and registry state untouched on failure. */
            newBinding->Removed = TRUE;
            newBinding->State = STRATA_BINDING_RETIRING;
            retireBinding = newBinding;
            g_Store.LastStatus = status;
        }
        StrataUnlockStore();

        if (retireBinding != NULL) {
            StrataStoreRetireBinding(retireBinding);
        }
        if (NT_SUCCESS(status)) {
            NTSTATUS notifySt = StrataStoreEnsureInterfaceNotify();
            if (!NT_SUCCESS(notifySt)) {
                StrataLockStore();
                g_Store.LastStatus = notifySt;
                StrataUnlockStore();
            }
        }
        StrataStoreDrainUnregisterList();
        return status;
    }

    case STRATA_STORE_ACTION_CLEAR: {
        PSTRATA_STORE_BINDING retireBinding = NULL;
        LIST_ENTRY pendingToRetire;
        InitializeListHead(&pendingToRetire);

        StrataLockStore();
        if (ReadAcquire(&g_Global.ShuttingDown) != 0) {
            status = STATUS_SHUTDOWN_IN_PROGRESS;
        } else {
            NTSTATUS invStatus = STATUS_SUCCESS;
            if (g_Store.ActiveBinding != NULL && !g_Global.PassthroughMode) {
                STRATA_U32 firstMask = 0u;
                STRATA_U32 secondMask = 0u;
                StrataStoreOrderNonLastFirst(g_Store.LastSlot, &firstMask, &secondMask);
                invStatus = StrataStoreWriteConsumedOrderedLocked(g_Store.ActiveBinding, firstMask,
                                                                  secondMask, g_Store.SlotSeq,
                                                                  g_Global.StorePartitionGuid);
            }
            /* Delete registry params before mutating RAM; stay fail-closed if delete fails. */
            status = StrataDeleteStoreParams();
            if (NT_SUCCESS(status)) {
                retireBinding = StrataStoreDetachActiveLocked();
                StrataStoreDetachPendingRemoveListLocked(&pendingToRetire);
                g_Global.StoreConfigured = FALSE;
                g_Global.StoreInvalidatedByPassthrough = FALSE;
                WriteRelease(&g_Global.StoreInvalidatedRegDirty, 0);
                RtlZeroMemory(g_Global.StorePartitionGuid, sizeof(g_Global.StorePartitionGuid));
                g_Store.SlotSeq = 0ULL;
                g_Store.LastSlot = -1;
                g_Store.LoadedOnBoot = FALSE;
                g_Store.PersistedVolumes = 0u;
                g_Store.LastStatus = NT_SUCCESS(invStatus) ? STATUS_SUCCESS : invStatus;
            } else {
                if (g_Global.PassthroughMode || g_Store.ActiveBinding == NULL ||
                    !NT_SUCCESS(invStatus)) {
                    StrataStoreSetInvalidatedLocked(TRUE);
                }
                g_Store.LastStatus = status;
            }
        }
        StrataUnlockStore();

        if (retireBinding != NULL) {
            StrataStoreRetireBinding(retireBinding);
        }
        StrataStoreRetireList(&pendingToRetire);
        StrataStoreDrainUnregisterList();
        return status;
    }

    case STRATA_STORE_ACTION_INVALIDATE: {
        if (g_Global.PassthroughMode) {
            StrataLockStore();
            if (ReadAcquire(&g_Global.ShuttingDown) != 0) {
                status = STATUS_SHUTDOWN_IN_PROGRESS;
            } else if (!g_Global.StoreConfigured) {
                status = STATUS_OBJECT_NAME_NOT_FOUND;
            } else {
                status = StrataStorePersistInvalidatedLocked(TRUE);
            }
            g_Store.LastStatus = status;
            StrataUnlockStore();
            return status;
        }

        UCHAR targetGuid[16] = {0};
        BOOLEAN needScan = FALSE;
        StrataLockStore();
        if (ReadAcquire(&g_Global.ShuttingDown) != 0) {
            status = STATUS_SHUTDOWN_IN_PROGRESS;
            g_Store.LastStatus = status;
            StrataUnlockStore();
            return status;
        }
        if (!g_Global.StoreConfigured) {
            status = STATUS_OBJECT_NAME_NOT_FOUND;
            g_Store.LastStatus = status;
            StrataUnlockStore();
            return status;
        }
        /*
         * Close the boot-load window and drop unconsumed PendingEntries before scanning outside
         * g_Store.Lock so concurrent auto-bind or late-arriving volumes cannot merge stale state.
         */
        g_Store.BootLoadAttempted = TRUE;
        StrataStoreFreePendingLocked();
        if (g_Store.ActiveBinding == NULL) {
            RtlCopyMemory(targetGuid, g_Global.StorePartitionGuid, sizeof(targetGuid));
            needScan = TRUE;
        }
        StrataUnlockStore();

        NTSTATUS scanError = STATUS_SUCCESS;
        if (needScan) {
            NTSTATUS scanStatus = StrataStoreScanAndBind(targetGuid, FALSE);
            if (!NT_SUCCESS(scanStatus)) {
                scanError = scanStatus;
            }
        }

        StrataLockStore();
        if (ReadAcquire(&g_Global.ShuttingDown) != 0) {
            status = STATUS_SHUTDOWN_IN_PROGRESS;
            g_Store.LastStatus = status;
        } else if (!g_Global.StoreConfigured) {
            status = STATUS_OBJECT_NAME_NOT_FOUND;
            g_Store.LastStatus = status;
        } else {
            g_Store.BootLoadAttempted = TRUE;
            StrataStoreFreePendingLocked();
            if (g_Store.ActiveBinding != NULL) {
                STRATA_U32 firstMask = 0u;
                STRATA_U32 secondMask = 0u;
                StrataStoreOrderNonLastFirst(g_Store.LastSlot, &firstMask, &secondMask);
                status = StrataStoreWriteConsumedOrderedLocked(g_Store.ActiveBinding, firstMask,
                                                               secondMask, g_Store.SlotSeq,
                                                               g_Global.StorePartitionGuid);
                if (NT_SUCCESS(status)) {
                    StrataStoreSetInvalidatedLocked(FALSE);
                } else {
                    NTSTATUS persistStatus = StrataStorePersistInvalidatedLocked(TRUE);
                    if (!NT_SUCCESS(persistStatus)) {
                        status = persistStatus;
                    }
                }
                g_Store.LastStatus = status;
            } else {
                /*
                 * Store partition detached or failed to bind: persist
                 * StoreInvalidatedByPassthrough=1 (matching passthrough mode) so a late-arriving
                 * store partition or subsequent boot fails closed to Model 1A.
                 */
                status = StrataStorePersistInvalidatedLocked(TRUE);
                g_Store.LastStatus =
                    (NT_SUCCESS(status) && !NT_SUCCESS(scanError)) ? scanError : status;
            }
        }
        StrataUnlockStore();
        return status;
    }

    default:
        return STATUS_INVALID_PARAMETER;
    }
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
_Requires_lock_held_(Vol->StateLock) static BOOLEAN
StrataStoreIsVolumeCleanLocked(_In_ const STRATA_VOLUME_CTX *Vol,
                               _In_opt_ const STRATA_BITMAP_STATE *State)
{
    return (State != NULL && ReadAcquire(&Vol->Suppressed) == 0 &&
            StrataCbtGetMode(State) == STRATA_MODE_NORMAL &&
            (StrataCbtQueryFlags(State) &
             (STRATA_VOL_FLAG_OVERFLOW | STRATA_VOL_FLAG_RESYNC_REQUIRED)) == 0u &&
            State->CurrentEpochId >= 1ULL && State->CurrentEpochId < STRATA_U64_MAX)
               ? TRUE
               : FALSE;
}

_Success_(return != FALSE) _Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static BOOLEAN
StrataStoreCopyVolumeSlice(_Inout_ PSTRATA_VOLUME_CTX Vol, _In_ ULONG64 ExpectedBitmapBytes,
                           _In_ ULONG64 ExpectedEpochId,
                           _In_reads_bytes_(16) const UCHAR ExpectedContinuityId[16],
                           _In_ ULONG64 VolOffset, _Out_writes_bytes_all_(WantBytes) PUCHAR OutBuf,
                           _In_ ULONG WantBytes)
{
    BOOLEAN ok = FALSE;
    StrataLockVolumeState(Vol);
    const STRATA_BITMAP_STATE *state =
        (const STRATA_BITMAP_STATE *)ReadPointerAcquire(&Vol->ActiveState);
    if (StrataStoreIsVolumeCleanLocked(Vol, state) && state->BitmapBytes == ExpectedBitmapBytes &&
        state->CurrentEpochId == ExpectedEpochId &&
        StrataStoreGuidEquals(Vol->ContinuityId, ExpectedContinuityId)) {
        STRATA_U64 copied = 0ULL;
        if (StrataCbtReadActiveChunk(state, VolOffset, OutBuf, (STRATA_U64)WantBytes, &copied) &&
            copied == (STRATA_U64)WantBytes) {
            ok = TRUE;
        }
    }
    StrataUnlockVolumeState(Vol);
    return ok;
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL)
_Requires_lock_held_(g_Store.Lock) static BOOLEAN
StrataStoreVerifyShutdownVolumesLocked(_In_ PSTRATA_STORE_BINDING Binding,
                                       _In_reads_(AcceptedCount)
                                       const STRATA_STORE_VOL_ENTRY *DirEntries,
                                       _In_ _In_range_(0, STRATA_STORE_MAX_VOLUMES)
                                           ULONG AcceptedCount)
{
    if (AcceptedCount > STRATA_STORE_MAX_VOLUMES) {
        return FALSE;
    }
    for (ULONG i = 0u; i < AcceptedCount; i++) {
        PSTRATA_VOLUME_CTX vol = StrataGetVolumeCtx(Binding->ShutdownVols[i].Device);
        BOOLEAN ok = FALSE;

        StrataLockVolumeState(vol);
        /* Drain any in-flight write/DSM that observed ShuttingDown=1 before checking flags. */
        StrataDrainWritePath(vol);
        const STRATA_BITMAP_STATE *state =
            (const STRATA_BITMAP_STATE *)ReadPointerAcquire(&vol->ActiveState);
        if (StrataStoreIsVolumeCleanLocked(vol, state) &&
            state->VolumeSizeBytes == DirEntries[i].VolumeSizeBytes &&
            state->BlockCount == DirEntries[i].BlockCount &&
            state->BitmapBytes == Binding->ShutdownVols[i].BitmapBytes &&
            state->CurrentEpochId == DirEntries[i].CurrentEpochId &&
            StrataStoreGuidEquals(vol->ContinuityId, DirEntries[i].ContinuityId)) {
            if (!Binding->ShutdownVols[i].AllZero || StrataCbtIsActiveEpochAllZero(state)) {
                ok = TRUE;
            }
        }
        StrataUnlockVolumeState(vol);

        if (!ok) {
            return FALSE;
        }
    }
    return TRUE;
}

/*
 * Publishes ShutdownInvalidated = 1 under leaf spinlock PostShutdownIrpLock so every
 * > PASSIVE_LEVEL writer in StrataStoreInvalidateOrDeferIrp either enqueues strictly before
 * publication (and is drained by PostShutdownWorkItem) or observes ShutdownInvalidated == 1
 * and skips deferral. Lock order: g_Store.Lock -> PostShutdownIrpLock.
 */
_IRQL_requires_(PASSIVE_LEVEL) _Requires_lock_held_(g_Store.Lock) static VOID
StrataStorePublishShutdownInvalidatedLocked(VOID)
{
    KIRQL oldIrql = PASSIVE_LEVEL;
    KeAcquireSpinLock(&g_Store.PostShutdownIrpLock, &oldIrql);
    WriteRelease(&g_Store.ShutdownInvalidated, 1);
    KeReleaseSpinLock(&g_Store.PostShutdownIrpLock, oldIrql);
}

_Use_decl_annotations_ VOID StrataStoreHandleShutdown(VOID)
{
    /* Block mutating control IOCTLs for the remainder of shutdown (Pass 1 -> Pass 2 TOCTOU). */
    WriteRelease(&g_Global.ShuttingDown, 1);

    /*
     * LastChanceShutdown: strictly non-paged, ZERO heap allocations, ZERO file I/O.
     * Writes directory + bitmap payload first, flushes media, re-verifies all accepted
     * volumes, writes VALID_SHUTDOWN header last, and flushes media again.
     */
    if (!g_Store.Initialized || g_Global.PassthroughMode) {
        return;
    }

    StrataLockStore();
    PSTRATA_STORE_BINDING binding = g_Store.ActiveBinding;
    if (binding == NULL || !StrataStoreBindingReady(binding)) {
        StrataUnlockStore();
        return;
    }

    /*
     * Never emit a new VALID_SHUTDOWN while StoreInvalidatedByPassthrough is set (e.g., after an
     * earlier invalidation failure): clear 1 - LastSlot then LastSlot to CONSUMED(SlotSeq) with
     * per-slot flush (zero alloc, zero file/registry I/O) so the next boot fails closed cleanly.
     */
    if (g_Global.StoreInvalidatedByPassthrough) {
        STRATA_U32 firstMask = 0u;
        STRATA_U32 secondMask = 0u;
        StrataStoreOrderNonLastFirst(g_Store.LastSlot, &firstMask, &secondMask);
        g_Store.LastStatus = StrataStoreWriteConsumedOrderedLocked(
            binding, firstMask, secondMask, g_Store.SlotSeq, g_Global.StorePartitionGuid);
        StrataStorePublishShutdownInvalidatedLocked();
        StrataUnlockStore();
        return;
    }

    /* Guard against SlotSeq wrap or producing rejected SlotSeq == UINT64_MAX. */
    if (g_Store.SlotSeq >= STRATA_U64_MAX - 1ULL) {
        STRATA_U32 firstMask = 0u;
        STRATA_U32 secondMask = 0u;
        StrataStoreOrderNonLastFirst(g_Store.LastSlot, &firstMask, &secondMask);
        NTSTATUS invSt = StrataStoreWriteConsumedOrderedLocked(binding, firstMask, secondMask, 0ULL,
                                                               g_Global.StorePartitionGuid);
        if (NT_SUCCESS(invSt)) {
            g_Store.SlotSeq = 0ULL;
            g_Store.LastSlot = -1;
        }
        g_Store.LastStatus = STATUS_INTEGER_OVERFLOW;
        StrataStorePublishShutdownInvalidatedLocked();
        StrataUnlockStore();
        return;
    }

    LONG targetSlot = (g_Store.LastSlot == 0) ? 1 : 0;
    STRATA_U32 targetSlotMask =
        (targetSlot == 0) ? STRATA_STORE_SLOT_MASK_A : STRATA_STORE_SLOT_MASK_B;
    ULONG64 nextSeq = g_Store.SlotSeq + 1ULL;
    ULONG64 slotBase = (targetSlot == 0) ? 0ULL : binding->SlotBytes;

    RtlZeroMemory(binding->DirStage, STRATA_STORE_MAX_DIR_BYTES);
    STRATA_STORE_VOL_ENTRY *dirEntries = (STRATA_STORE_VOL_ENTRY *)(PVOID)binding->DirStage;

    ULONG acceptedCount = 0u;
    ULONG64 rawPayloadUsed = 0ULL;
    ULONG64 lastId = 0ULL;

    /* Pass 1: filter eligible GPT volumes, detect ALL_ZERO clean volumes, and enforce SlotBytes. */
    for (;;) {
        WDFDEVICE batch[STRATA_STORE_VOL_BATCH];
        ULONG count = StrataSnapshotVolumeBatch(&lastId, batch, RTL_NUMBER_OF(batch));
        if (count == 0u) {
            break;
        }

        for (ULONG i = 0u; i < count; i++) {
            WDFDEVICE dev = batch[i];
            if (acceptedCount >= STRATA_STORE_MAX_VOLUMES) {
                WdfObjectDereference(dev);
                continue;
            }

            PSTRATA_VOLUME_CTX vol = StrataGetVolumeCtx(dev);
            BOOLEAN accepted = FALSE;
            ULONG64 entryBitmapBytes = 0ULL;
            BOOLEAN allZero = FALSE;

            StrataLockVolumeState(vol);
            /* Drain writers that entered before ShuttingDown=1 so Pass 2 sees their dirty bits. */
            StrataDrainWritePath(vol);
            STRATA_BITMAP_STATE *state =
                (STRATA_BITMAP_STATE *)ReadPointerAcquire(&vol->ActiveState);
            /*
             * Never persist or arm ShutdownPersisted on StrataCbtStore itself: store I/O traverses
             * the Volume filter stack under g_Store.Lock and must never self-invalidate or recurse.
             */
            BOOLEAN isStoreVolume =
                (vol->HasGptPartitionGuid &&
                 StrataStoreGuidEquals(vol->GptPartitionGuid, g_Global.StorePartitionGuid)) ||
                (binding->FileObject != NULL && binding->FileObject->DeviceObject != NULL &&
                 WdfDeviceWdmGetPhysicalDevice(dev) == binding->FileObject->DeviceObject);
            if (!isStoreVolume && StrataStoreIsVolumeCleanLocked(vol, state) &&
                vol->HasGptPartitionGuid && !StrataStoreGuidIsZero(vol->GptPartitionGuid) &&
                !StrataStoreGuidIsZero(vol->ContinuityId)) {
                BOOLEAN dup = FALSE;
                for (ULONG j = 0u; j < acceptedCount; j++) {
                    if (StrataStoreGuidEquals(dirEntries[j].GptPartitionGuid,
                                              vol->GptPartitionGuid)) {
                        dup = TRUE;
                        break;
                    }
                }
                if (!dup) {
                    allZero = StrataCbtIsActiveEpochAllZero(state) ? TRUE : FALSE;
                    if (StrataStoreCanFitEntry(binding->SlotBytes, acceptedCount, rawPayloadUsed,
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
                        WriteRelease(&vol->ShutdownPersisted, 1);
                        accepted = TRUE;
                    }
                }
            }
            StrataUnlockVolumeState(vol);

            if (accepted) {
                binding->ShutdownVols[acceptedCount].Device = dev;
                binding->ShutdownVols[acceptedCount].BitmapBytes = entryBitmapBytes;
                binding->ShutdownVols[acceptedCount].AllZero = allZero;
                acceptedCount++;
            } else {
                WdfObjectDereference(dev);
            }
        }
        if (acceptedCount >= STRATA_STORE_MAX_VOLUMES) {
            break;
        }
    }

    /* Even with zero eligible volumes, supersede any prior VALID_SHUTDOWN slot with CONSUMED. */
    if (acceptedCount == 0u) {
        NTSTATUS cStatus = StrataStoreWriteConsumedOrderedLocked(
            binding, targetSlotMask, 0u, nextSeq, g_Global.StorePartitionGuid);
        if (NT_SUCCESS(cStatus)) {
            g_Store.SlotSeq = nextSeq;
            g_Store.LastSlot = targetSlot;
        }
        g_Store.LastStatus = cStatus;
        StrataStorePublishShutdownInvalidatedLocked();
        StrataUnlockStore();
        return;
    }

    ULONG64 dirBytes = StrataStoreDirBytesForCount(acceptedCount);
    ULONG64 payloadBytes = StrataStoreAlignUpPage(rawPayloadUsed);
    NTSTATUS status = STATUS_SUCCESS;

    STRATA_SHA256_CTX payloadSha;
    StrataSha256Init(&payloadSha);

    if (dirBytes == 0ULL || dirBytes > STRATA_STORE_MAX_DIR_BYTES ||
        dirBytes > STRATA_STORE_IO_CHUNK) {
        status = STATUS_INVALID_PARAMETER;
    } else {
        /* Pass 2: write Directory then stream 4 KiB-aligned Payload through 64 KiB BounceBuffer. */
        ULONG dirWriteLen = (ULONG)dirBytes;
        StrataSha256Update(&payloadSha, binding->DirStage, dirWriteLen);
        RtlCopyMemory(binding->BounceBuffer, binding->DirStage, (SIZE_T)dirWriteLen);
        status = StrataStoreTransferBounceLocked(binding, IRP_MJ_WRITE, dirWriteLen,
                                                 slotBase + STRATA_STORE_PAGE_SIZE);
    }

    ULONG bounceUsed = 0u;
    ULONG64 diskWriteOff = slotBase + STRATA_STORE_PAGE_SIZE + dirBytes;
    for (ULONG i = 0u; NT_SUCCESS(status) && i < acceptedCount; i++) {
        if (binding->ShutdownVols[i].AllZero) {
            continue;
        }
        PSTRATA_VOLUME_CTX vol = StrataGetVolumeCtx(binding->ShutdownVols[i].Device);
        ULONG64 totalVolBytes = binding->ShutdownVols[i].BitmapBytes;
        ULONG64 volOff = 0ULL;

        while (volOff < totalVolBytes) {
            ULONG avail = STRATA_STORE_IO_CHUNK - bounceUsed;
            ULONG64 rem = totalVolBytes - volOff;
            ULONG want = (rem < (ULONG64)avail) ? (ULONG)rem : avail;

            if (!StrataStoreCopyVolumeSlice(vol, totalVolBytes, dirEntries[i].CurrentEpochId,
                                            dirEntries[i].ContinuityId, volOff,
                                            binding->BounceBuffer + bounceUsed, want)) {
                status = STATUS_INVALID_DEVICE_STATE;
                break;
            }
            volOff += want;
            bounceUsed += want;

            if (bounceUsed == STRATA_STORE_IO_CHUNK) {
                StrataSha256Update(&payloadSha, binding->BounceBuffer, STRATA_STORE_IO_CHUNK);
                status = StrataStoreTransferBounceLocked(binding, IRP_MJ_WRITE,
                                                         STRATA_STORE_IO_CHUNK, diskWriteOff);
                if (!NT_SUCCESS(status)) {
                    break;
                }
                diskWriteOff += STRATA_STORE_IO_CHUNK;
                bounceUsed = 0u;
            }
        }
    }

    if (NT_SUCCESS(status) && bounceUsed > 0u && bounceUsed <= STRATA_STORE_IO_CHUNK) {
        ULONG64 alignedLen = StrataStoreAlignUpPage((STRATA_U64)bounceUsed);
        if (alignedLen == 0ULL || alignedLen > STRATA_STORE_IO_CHUNK) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            ULONG flushLen = (ULONG)alignedLen;
            if (flushLen > bounceUsed) {
                RtlZeroMemory(binding->BounceBuffer + bounceUsed, (SIZE_T)(flushLen - bounceUsed));
            }
            StrataSha256Update(&payloadSha, binding->BounceBuffer, flushLen);
            status = StrataStoreTransferBounceLocked(binding, IRP_MJ_WRITE, flushLen, diskWriteOff);
        }
    }

    /* Flush directory + payload to media BEFORE writing the VALID_SHUTDOWN header. */
    if (NT_SUCCESS(status)) {
        status = StrataStoreFlushLocked(binding);
    }

    /*
     * Arm ShutdownCommitArmed strictly before Pass 3 drains every accepted volume's WriteRundown:
     * writers entering before Pass 3 are caught by Pass 3 (preventing VALID_SHUTDOWN), while
     * writers entering after Pass 3 are guaranteed to observe ShutdownCommitArmed == 1 and wait
     * on g_Store.Lock (or PostShutdownWorkItem) before their IRP reaches disk.
     */
    if (NT_SUCCESS(status)) {
        (VOID) InterlockedExchange(&g_Global.PostShutdownWriteSeen, 0);
        (VOID) InterlockedExchange(&g_Store.ShutdownCommitArmed, 1);

        if (ReadAcquire(&g_Global.PostShutdownWriteSeen) != 0 ||
            !StrataStoreVerifyShutdownVolumesLocked(binding, dirEntries, acceptedCount) ||
            ReadAcquire(&g_Global.PostShutdownWriteSeen) != 0) {
            status = STATUS_INVALID_DEVICE_STATE;
        }
    }

    BOOLEAN validShutdownWritten = FALSE;
    if (NT_SUCCESS(status)) {
        STRATA_U8 payloadDigest[STRATA_STORE_SHA256_LEN];
        StrataSha256Final(&payloadSha, payloadDigest);
        StrataStoreBuildHeader((STRATA_STORE_SLOT_HEADER *)(PVOID)binding->BounceBuffer,
                               STRATA_STORE_STATE_VALID_SHUTDOWN, nextSeq,
                               g_Global.StorePartitionGuid, acceptedCount, dirBytes, payloadBytes,
                               payloadDigest);
        validShutdownWritten = TRUE;
        status = StrataStoreTransferBounceLocked(binding, IRP_MJ_WRITE, STRATA_STORE_PAGE_SIZE,
                                                 slotBase);
        if (NT_SUCCESS(status)) {
            status = StrataStoreFlushLocked(binding);
        }
    }

    /*
     * Re-drain accepted volumes and recheck PostShutdownWriteSeen while STILL holding g_Store.Lock
     * so any write/DSM racing during VALID_SHUTDOWN header write or flush immediately rolls back
     * to CONSUMED + flush before releasing g_Store.Lock.
     */
    if (NT_SUCCESS(status) &&
        (ReadAcquire(&g_Global.PostShutdownWriteSeen) != 0 ||
         !StrataStoreVerifyShutdownVolumesLocked(binding, dirEntries, acceptedCount) ||
         ReadAcquire(&g_Global.PostShutdownWriteSeen) != 0)) {
        status = STATUS_INVALID_DEVICE_STATE;
    }

    if (NT_SUCCESS(status)) {
        g_Store.SlotSeq = nextSeq;
        g_Store.LastSlot = targetSlot;
        (VOID) InterlockedExchange(&g_Store.ShutdownSlotCommitted, 1);
    } else {
        /* Fail closed: supersede any earlier or aborted VALID_SHUTDOWN slot with CONSUMED. */
        NTSTATUS cStatus = StrataStoreWriteConsumedOrderedLocked(
            binding, targetSlotMask, 0u, nextSeq, g_Global.StorePartitionGuid);
        if (NT_SUCCESS(cStatus)) {
            g_Store.SlotSeq = nextSeq;
            g_Store.LastSlot = targetSlot;
            StrataStorePublishShutdownInvalidatedLocked();
        } else if (!validShutdownWritten) {
            StrataStorePublishShutdownInvalidatedLocked();
        } else {
            /* Keep ShutdownInvalidated == 0 so a subsequent late write retries CONSUMED + flush. */
            g_Store.SlotSeq = nextSeq;
            g_Store.LastSlot = targetSlot;
            (VOID) InterlockedExchange(&g_Store.ShutdownSlotCommitted, 1);
        }
    }
    g_Store.LastStatus = status;

    BOOLEAN clearPersisted = (ReadAcquire(&g_Store.ShutdownInvalidated) != 0) ? TRUE : FALSE;
    for (ULONG i = 0u; i < acceptedCount; i++) {
        if (clearPersisted) {
            PSTRATA_VOLUME_CTX vol = StrataGetVolumeCtx(binding->ShutdownVols[i].Device);
            WriteRelease(&vol->ShutdownPersisted, 0);
        }
        WdfObjectDereference(binding->ShutdownVols[i].Device);
        binding->ShutdownVols[i].Device = NULL;
    }

    StrataUnlockStore();
}

/*
 * Synchronously overwrites a committed LastChanceShutdown VALID_SHUTDOWN slot with CONSUMED +
 * IRP_MJ_FLUSH_BUFFERS before any late volume write, destructive DSM, or volume teardown
 * proceeds. Always publishes ShutdownInvalidated = 1 under PostShutdownIrpLock (even on I/O
 * error) so future IRPs never spin retrying or hang shutdown. Zero heap allocations, zero
 * file/registry I/O.
 */
_IRQL_requires_(PASSIVE_LEVEL) _Requires_lock_held_(g_Store.Lock) static VOID
StrataStoreInvalidateLocked(VOID)
{
    if (ReadAcquire(&g_Store.ShutdownInvalidated) != 0) {
        return;
    }
    if (ReadAcquire(&g_Store.ShutdownSlotCommitted) != 0) {
        PSTRATA_STORE_BINDING binding = g_Store.ActiveBinding;
        NTSTATUS invSt = STATUS_DEVICE_NOT_READY;
        if (StrataStoreBindingReady(binding) && (g_Store.LastSlot == 0 || g_Store.LastSlot == 1)) {
            STRATA_U32 slotMask =
                (g_Store.LastSlot == 0) ? STRATA_STORE_SLOT_MASK_A : STRATA_STORE_SLOT_MASK_B;
            invSt = StrataStoreWriteConsumedOrderedLocked(binding, slotMask, 0u, g_Store.SlotSeq,
                                                          g_Global.StorePartitionGuid);
        }
        g_Store.LastStatus = NT_SUCCESS(invSt) ? STATUS_INVALID_DEVICE_STATE : invSt;
        (VOID) InterlockedExchange(&g_Store.ShutdownSlotCommitted, 0);
    }
    StrataStorePublishShutdownInvalidatedLocked();
}

/*
 * Strictly called outside WriteRundown and vol->StateLock
 * (preserving lock order g_Store.Lock -> vol->StateLock).
 */
_IRQL_requires_(PASSIVE_LEVEL) static VOID StrataStoreInvalidatePostShutdown(VOID)
{
    if (!g_Store.LockInitialized || ReadAcquire(&g_Store.ShutdownCommitArmed) == 0 ||
        ReadAcquire(&g_Store.ShutdownInvalidated) != 0) {
        return;
    }

    StrataLockStore();
    StrataStoreInvalidateLocked();
    StrataUnlockStore();
}

/*
 * Teardown invalidation hook called strictly outside vol->StateLock (order g_Store.Lock ->
 * vol->StateLock): waits for any in-flight StrataStoreHandleShutdown without skipping when
 * ShutdownCommitArmed == 0, executes CONSUMED + flush if committed, and publishes
 * ShutdownInvalidated = 1 under PostShutdownIrpLock before unlocking g_Store.Lock.
 */
_Use_decl_annotations_ VOID StrataStoreInvalidateForTeardown(VOID)
{
    if (!g_Store.LockInitialized || ReadAcquire(&g_Store.ShutdownInvalidated) != 0) {
        return;
    }

    StrataLockStore();
    StrataStoreInvalidateLocked();
    StrataUnlockStore();
}

_Use_decl_annotations_ static VOID StrataStorePostShutdownWorkItem(WDFWORKITEM WorkItem)
{
    UNREFERENCED_PARAMETER(WorkItem);

    /* Always publishes ShutdownInvalidated = 1 under PostShutdownIrpLock before draining. */
    StrataStoreInvalidatePostShutdown();

    for (;;) {
        PIRP irp = NULL;
        WDFDEVICE device = NULL;
        KIRQL oldIrql = PASSIVE_LEVEL;
        KeAcquireSpinLock(&g_Store.PostShutdownIrpLock, &oldIrql);
        if (!IsListEmpty(&g_Store.PostShutdownIrpList)) {
            PLIST_ENTRY entry = RemoveHeadList(&g_Store.PostShutdownIrpList);
            InitializeListHead(entry);
            irp = CONTAINING_RECORD(entry, IRP, Tail.Overlay.ListEntry);
            device = (WDFDEVICE)irp->Tail.Overlay.DriverContext[0];
            irp->Tail.Overlay.DriverContext[0] = NULL;
        }
        KeReleaseSpinLock(&g_Store.PostShutdownIrpLock, oldIrql);

        if (irp == NULL) {
            break;
        }

        PDEVICE_OBJECT lower = NULL;
        if (device != NULL) {
            WDFIOTARGET target = WdfDeviceGetIoTarget(device);
            if (target != NULL) {
                lower = WdfIoTargetWdmGetTargetDeviceObject(target);
            }
        }
        if (lower != NULL) {
            /*
             * Irp was marked pending in StrataStoreInvalidateOrDeferIrp; copy (never skip) so
             * SL_PENDING_RETURNED stays on our preprocess stack location while the lower driver
             * receives a clean Control == 0 stack location. Volume filters register no KMDF I/O
             * queues, so direct IoCallDriver forwards straight to the lower device without
             * calling WdfDeviceWdmDispatchPreprocessedIrp outside EvtDeviceWdmIrpPreprocess.
             */
            IoCopyCurrentIrpStackLocationToNext(irp);
            (VOID) IoCallDriver(lower, irp);
        } else {
            irp->IoStatus.Status = STATUS_NO_SUCH_DEVICE;
            irp->IoStatus.Information = 0u;
            IoCompleteRequest(irp, IO_NO_INCREMENT);
        }
        if (device != NULL) {
            WdfObjectDereference(device);
        }
    }
}

_Use_decl_annotations_ BOOLEAN StrataStoreNeedsPostShutdownInvalidate(VOID)
{
    return (ReadAcquire(&g_Store.ShutdownCommitArmed) != 0 &&
            ReadAcquire(&g_Store.ShutdownInvalidated) == 0)
               ? TRUE
               : FALSE;
}

_Use_decl_annotations_ BOOLEAN StrataStoreIsShutdownInvalidated(VOID)
{
    return (ReadAcquire(&g_Store.ShutdownInvalidated) != 0) ? TRUE : FALSE;
}

_Use_decl_annotations_ NTSTATUS StrataStoreInvalidateOrDeferIrp(WDFDEVICE Device, PIRP Irp)
{
    if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
        StrataStoreInvalidatePostShutdown();
        IoSkipCurrentIrpStackLocation(Irp);
        return WdfDeviceWdmDispatchPreprocessedIrp(Device, Irp);
    }

    PSTRATA_VOLUME_CTX vol = StrataGetVolumeCtx(Device);
    KIRQL oldIrql = PASSIVE_LEVEL;
    KeAcquireSpinLock(&g_Store.PostShutdownIrpLock, &oldIrql);
    if (ReadAcquire(&g_Store.ShutdownInvalidated) != 0 || ReadAcquire(&g_Store.Unloading) != 0 ||
        vol == NULL || ReadAcquire(&vol->TrackingEligible) < 0 ||
        g_Store.PostShutdownWorkItem == NULL) {
        KeReleaseSpinLock(&g_Store.PostShutdownIrpLock, oldIrql);
        IoSkipCurrentIrpStackLocation(Irp);
        return WdfDeviceWdmDispatchPreprocessedIrp(Device, Irp);
    }
    WdfObjectReference(Device);
    IoMarkIrpPending(Irp);
    /* Only DriverContext[2..3] are reserved by KMDF; slot 0 is cleared before forwarding. */
    Irp->Tail.Overlay.DriverContext[0] = Device;
    InsertTailList(&g_Store.PostShutdownIrpList, &Irp->Tail.Overlay.ListEntry);
    WdfWorkItemEnqueue(g_Store.PostShutdownWorkItem);
    KeReleaseSpinLock(&g_Store.PostShutdownIrpLock, oldIrql);
    return STATUS_PENDING;
}

_Use_decl_annotations_ VOID StrataStoreFlushPostShutdownWorkItem(VOID)
{
    if (!g_Store.Initialized) {
        return;
    }

    /*
     * Hard publish barrier synchronizing prior TrackingEligible = -1 and ShutdownInvalidated = 1
     * writes with any > PASSIVE_LEVEL writer inside PostShutdownIrpLock before flushing.
     */
    KIRQL oldIrql = PASSIVE_LEVEL;
    KeAcquireSpinLock(&g_Store.PostShutdownIrpLock, &oldIrql);
    KeReleaseSpinLock(&g_Store.PostShutdownIrpLock, oldIrql);

    if (g_Store.PostShutdownWorkItem != NULL) {
        WdfWorkItemFlush(g_Store.PostShutdownWorkItem);
    }
}
