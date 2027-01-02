/* SPDX-License-Identifier: CC0-1.0 */

#include "driver.h"

/* 5-second synchronous IOCTL timeout for volume geometry and bus-type queries. */
#define STRATA_IOCTL_TIMEOUT_SEC 5
/* 1 ms fallback sleep after short busy-wait during write-path slot drain. */
#define STRATA_DRAIN_SPIN_ITERS 64u
#define STRATA_DRAIN_SLEEP_100NS (-10000LL)
/* Per-IRP DSM word-marking cap (65536 * 64 * 64 KiB = 256 GiB) to stay clear of DPC watchdogs. */
#define STRATA_DSM_MAX_WORDS 65536ULL

_Must_inspect_result_ _IRQL_requires_max_(DISPATCH_LEVEL) static BOOLEAN
StrataTryReserveBitmapPool(_In_ ULONG64 Bytes)
{
    if (Bytes == 0ULL || Bytes > STRATA_MAX_VOLUME_BITMAP_POOL_BYTES) {
        return FALSE;
    }

    LONG64 add = (LONG64)Bytes;
    LONG64 maxTotal = (LONG64)STRATA_MAX_TOTAL_BITMAP_POOL_BYTES;
    LONG64 cur = ReadAcquire64(&g_Global.BitmapPoolBytes);
    for (;;) {
        if (cur < 0LL || add > (maxTotal - cur)) {
            return FALSE;
        }
        LONG64 next = cur + add;
        LONG64 prev = InterlockedCompareExchange64(&g_Global.BitmapPoolBytes, next, cur);
        if (prev == cur) {
            return TRUE;
        }
        cur = prev;
        YieldProcessor();
    }
}

_IRQL_requires_max_(DISPATCH_LEVEL) static VOID StrataReleaseBitmapPool(_In_ ULONG64 Bytes)
{
    if (Bytes > 0ULL && Bytes <= STRATA_MAX_TOTAL_BITMAP_POOL_BYTES) {
        (VOID) InterlockedExchangeAdd64(&g_Global.BitmapPoolBytes, -(LONG64)Bytes);
    }
}

_Use_decl_annotations_ NTSTATUS StrataAllocBitmapState(STRATA_U64 VolumeSizeBytes,
                                                       STRATA_U32 InitialFlags,
                                                       STRATA_BITMAP_STATE **OutState)
{
    *OutState = NULL;

    STRATA_U64 blockCount = 0ULL;
    STRATA_U64 wordCount = 0ULL;
    STRATA_U64 bitmapBytes = 0ULL;
    if (!StrataCbtComputeLayout(VolumeSizeBytes, &blockCount, &wordCount, &bitmapBytes)) {
        return STATUS_INVALID_PARAMETER;
    }

    if (bitmapBytes == 0ULL || bitmapBytes > (STRATA_MAX_VOLUME_BITMAP_POOL_BYTES / 2ULL)) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    ULONG64 reservedPoolBytes = bitmapBytes * 2ULL;

    /* Cache-line align dual-epoch backing storage behind the allocation header. */
    SIZE_T alignMask = (SIZE_T)(SYSTEM_CACHE_ALIGNMENT_SIZE - 1u);
    SIZE_T headerBytes = (sizeof(STRATA_BITMAP_ALLOC) + alignMask) & ~alignMask;
    SIZE_T totalBytes = 0u;
    if (!NT_SUCCESS(RtlSizeTAdd(headerBytes, (SIZE_T)reservedPoolBytes, &totalBytes))) {
        return STATUS_INTEGER_OVERFLOW;
    }

    if (!StrataTryReserveBitmapPool(reservedPoolBytes)) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    PSTRATA_BITMAP_ALLOC alloc = (PSTRATA_BITMAP_ALLOC)ExAllocatePool2(
        POOL_FLAG_NON_PAGED | POOL_FLAG_CACHE_ALIGNED, totalBytes, STRATA_POOL_TAG);
    if (alloc == NULL) {
        StrataReleaseBitmapPool(reservedPoolBytes);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    STRATA_ATOMIC_U64 *backing = (STRATA_ATOMIC_U64 *)(PVOID)((PUCHAR)alloc + headerBytes);
    StrataCbtInitState(&alloc->State, VolumeSizeBytes, blockCount, wordCount, bitmapBytes, backing,
                       InitialFlags);
    alloc->ReservedPoolBytes = reservedPoolBytes;
    *OutState = &alloc->State;
    return STATUS_SUCCESS;
}

_Use_decl_annotations_ VOID StrataFreeBitmapState(STRATA_BITMAP_STATE *State)
{
    if (State == NULL) {
        return;
    }

    PSTRATA_BITMAP_ALLOC alloc = CONTAINING_RECORD(State, STRATA_BITMAP_ALLOC, State);
    StrataReleaseBitmapPool(alloc->ReservedPoolBytes);
    ExFreePoolWithTag(alloc, STRATA_POOL_TAG);
}

_Use_decl_annotations_ ULONG StrataSnapshotVolumeBatch(PULONG64 LastInstanceId,
                                                       WDFDEVICE *OutDevices, ULONG MaxCount)
{
    ULONG count = 0u;
    ULONG64 lastId = *LastInstanceId;

    WdfWaitLockAcquire(g_Global.VolumeListLock, NULL);
    for (PLIST_ENTRY e = g_Global.VolumeList.Flink; e != &g_Global.VolumeList && count < MaxCount;
         e = e->Flink) {
        PSTRATA_VOLUME_CTX v = CONTAINING_RECORD(e, STRATA_VOLUME_CTX, ListEntry);
        if (v->InstanceId > lastId) {
            WdfObjectReference(v->Device);
            OutDevices[count++] = v->Device;
            lastId = v->InstanceId;
        }
    }
    WdfWaitLockRelease(g_Global.VolumeListLock);

    *LastInstanceId = lastId;
    return count;
}

_Use_decl_annotations_ VOID StrataDrainWritePath(PSTRATA_VOLUME_CTX Vol)
{
    if (Vol->CpuSlots == NULL || Vol->CpuCount == 0u) {
        return;
    }

    LONG64 oldGen = InterlockedIncrement64(&Vol->ActiveGen) - 1LL;
    ULONG oldSlot = (ULONG)oldGen & 1u;

    for (ULONG c = 0u; c < Vol->CpuCount; c++) {
        ULONG spins = 0u;
        while (ReadAcquire(&Vol->CpuSlots[c].Ref[oldSlot]) != 0) {
            if (spins < STRATA_DRAIN_SPIN_ITERS) {
                spins++;
                YieldProcessor();
            } else {
                LARGE_INTEGER delay;
                delay.QuadPart = STRATA_DRAIN_SLEEP_100NS;
                (VOID) KeDelayExecutionThread(KernelMode, FALSE, &delay);
            }
        }
    }
}

_Must_inspect_result_ _IRQL_requires_max_(DISPATCH_LEVEL) static BOOLEAN
StrataAcquireWriteRundown(_Inout_ PSTRATA_VOLUME_CTX Vol, _Out_ PSTRATA_WRITE_GUARD OutGuard)
{
    OutGuard->Cpu = 0u;
    OutGuard->Slot = 0u;

    ULONG cpuCount = Vol->CpuCount;
    if (Vol->TeardownRundown == NULL || Vol->CpuSlots == NULL || cpuCount == 0u) {
        return FALSE;
    }
    if (!ExAcquireRundownProtectionCacheAware(Vol->TeardownRundown)) {
        return FALSE;
    }

    ULONG cpu = KeGetCurrentProcessorNumberEx(NULL);
    if (cpu >= cpuCount) {
        cpu %= cpuCount;
    }

    for (;;) {
        LONG64 gen = ReadAcquire64(&Vol->ActiveGen);
        ULONG slot = (ULONG)gen & 1u;
        InterlockedIncrement(&Vol->CpuSlots[cpu].Ref[slot]);
        if (ReadAcquire64(&Vol->ActiveGen) == gen) {
            OutGuard->Cpu = cpu;
            OutGuard->Slot = slot;
            return TRUE;
        }
        InterlockedDecrement(&Vol->CpuSlots[cpu].Ref[slot]);
        YieldProcessor();
    }
}

_IRQL_requires_max_(DISPATCH_LEVEL) static VOID
StrataReleaseWriteRundown(_Inout_ PSTRATA_VOLUME_CTX Vol, _In_ const STRATA_WRITE_GUARD *Guard)
{
    InterlockedDecrement(&Vol->CpuSlots[Guard->Cpu].Ref[Guard->Slot]);
    ExReleaseRundownProtectionCacheAware(Vol->TeardownRundown);
}

_IRQL_requires_max_(DISPATCH_LEVEL) static VOID StrataEnqueueResize(_Inout_ PSTRATA_VOLUME_CTX Vol)
{
    if (ReadAcquire(&g_Global.ShuttingDown) == 0 && Vol->ResizeWorkItem != NULL &&
        ReadAcquire(&Vol->TrackingEligible) > 0 &&
        InterlockedExchange(&Vol->ResizePending, 1) == 0) {
        WdfWorkItemEnqueue(Vol->ResizeWorkItem);
    }
}

_Success_(NT_SUCCESS(return) || return == STATUS_BUFFER_OVERFLOW) _Must_inspect_result_
_IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataSendSyncIoctl(_In_ WDFDEVICE Device, _In_ ULONG IoctlCode,
                    _In_reads_bytes_opt_(InLen) PVOID InBuf, _In_ ULONG InLen,
                    _Out_writes_bytes_all_(OutLen) PVOID OutBuf, _In_ ULONG OutLen,
                    _Out_ PULONG_PTR OutBytes)
{
    *OutBytes = 0u;
    if (OutLen == 0u) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlZeroMemory(OutBuf, OutLen);

    WDFIOTARGET target = WdfDeviceGetIoTarget(Device);
    if (target == NULL) {
        return STATUS_DEVICE_REMOVED;
    }

    WDFREQUEST req = NULL;
    NTSTATUS status = WdfRequestCreate(WDF_NO_OBJECT_ATTRIBUTES, target, &req);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_OBJECT_ATTRIBUTES memAttrs;
    WDF_OBJECT_ATTRIBUTES_INIT(&memAttrs);
    memAttrs.ParentObject = req;

    WDFMEMORY inMem = NULL;
    if (InBuf != NULL && InLen > 0u) {
        status = WdfMemoryCreatePreallocated(&memAttrs, InBuf, InLen, &inMem);
        if (!NT_SUCCESS(status)) {
            WdfObjectDelete(req);
            return status;
        }
    }

    WDFMEMORY outMem = NULL;
    status = WdfMemoryCreatePreallocated(&memAttrs, OutBuf, OutLen, &outMem);
    if (!NT_SUCCESS(status)) {
        WdfObjectDelete(req);
        return status;
    }

    status = WdfIoTargetFormatRequestForIoctl(target, req, IoctlCode, inMem, NULL, outMem, NULL);
    if (!NT_SUCCESS(status)) {
        WdfObjectDelete(req);
        return status;
    }

    status = WdfRequestAllocateTimer(req);
    if (!NT_SUCCESS(status)) {
        WdfObjectDelete(req);
        return status;
    }

    WDF_REQUEST_SEND_OPTIONS opts;
    WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_SYNCHRONOUS);
    WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_SEC(STRATA_IOCTL_TIMEOUT_SEC));

    BOOLEAN sent = WdfRequestSend(req, target, &opts);
    status = WdfRequestGetStatus(req);
    if (!sent && NT_SUCCESS(status)) {
        status = STATUS_UNSUCCESSFUL;
    }
    if (NT_SUCCESS(status) || status == STATUS_BUFFER_OVERFLOW) {
        *OutBytes = WdfRequestGetInformation(req);
    }

    WdfObjectDelete(req);
    return status;
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataQueryVolumeLength(_In_ WDFDEVICE Device, _Out_ PULONG64 OutLength)
{
    *OutLength = 0ULL;
    GET_LENGTH_INFORMATION info = {0};
    ULONG_PTR bytes = 0u;
    NTSTATUS status = StrataSendSyncIoctl(Device, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0u, &info,
                                          sizeof(info), &bytes);
    if (!NT_SUCCESS(status) || bytes < sizeof(info) || info.Length.QuadPart <= 0) {
        return NT_SUCCESS(status) ? STATUS_INVALID_DEVICE_STATE : status;
    }
    *OutLength = (ULONG64)info.Length.QuadPart;
    return STATUS_SUCCESS;
}

_IRQL_requires_(PASSIVE_LEVEL) static BOOLEAN StrataIsRemovableBus(_In_ WDFDEVICE Device)
{
    STORAGE_PROPERTY_QUERY query = {0};
    query.PropertyId = StorageDeviceProperty;
    query.QueryType = PropertyStandardQuery;
    STORAGE_DEVICE_DESCRIPTOR desc = {0};
    ULONG_PTR bytes = 0u;
    NTSTATUS status = StrataSendSyncIoctl(Device, IOCTL_STORAGE_QUERY_PROPERTY, &query,
                                          sizeof(query), &desc, sizeof(desc), &bytes);
    if ((!NT_SUCCESS(status) && status != STATUS_BUFFER_OVERFLOW) ||
        bytes < RTL_SIZEOF_THROUGH_FIELD(STORAGE_DEVICE_DESCRIPTOR, BusType)) {
        return FALSE;
    }
    return StrataIsRemovableBusDescriptor(&desc);
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataQueryPdoName(_In_ WDFDEVICE Device, _Out_ PUNICODE_STRING OutName)
{
    RtlZeroMemory(OutName, sizeof(*OutName));
    WDFMEMORY mem = NULL;
    NTSTATUS status =
        WdfDeviceAllocAndQueryProperty(Device, DevicePropertyPhysicalDeviceObjectName,
                                       NonPagedPoolNx, WDF_NO_OBJECT_ATTRIBUTES, &mem);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    SIZE_T rawBytes = 0u;
    const WCHAR *raw = (const WCHAR *)WdfMemoryGetBuffer(mem, &rawBytes);
    SIZE_T chars = 0u;
    if (raw != NULL && rawBytes >= sizeof(WCHAR) && (rawBytes % sizeof(WCHAR)) == 0u) {
        SIZE_T maxChars = rawBytes / sizeof(WCHAR);
        while (chars < maxChars && raw[chars] != L'\0') {
            chars++;
        }
    }
    if (chars == 0u || chars >= STRATA_CBT_MAX_NAME_CHARS) {
        WdfObjectDelete(mem);
        return STATUS_NAME_TOO_LONG;
    }

    SIZE_T allocBytes = (chars + 1u) * sizeof(WCHAR);
    PWCHAR copy = (PWCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, allocBytes, STRATA_POOL_TAG);
    if (copy == NULL) {
        WdfObjectDelete(mem);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(copy, raw, chars * sizeof(WCHAR));
    copy[chars] = L'\0';
    WdfObjectDelete(mem);

    OutName->Buffer = copy;
    OutName->Length = (USHORT)(chars * sizeof(WCHAR));
    OutName->MaximumLength = (USHORT)allocBytes;
    return STATUS_SUCCESS;
}

_IRQL_requires_(PASSIVE_LEVEL) static BOOLEAN
StrataQueryPartitionInfoEx(_In_ WDFDEVICE Device, _Out_writes_bytes_all_(16) PUCHAR OutPartGuid,
                           _Out_ PBOOLEAN OutIsCbtStore)
{
    static const UCHAR kStoreTypeGuid[16] = STRATA_CBT_STORE_TYPE_GUID_BYTES;
    RtlZeroMemory(OutPartGuid, 16u);
    *OutIsCbtStore = FALSE;

    PARTITION_INFORMATION_EX info = {0};
    ULONG_PTR bytes = 0u;
    NTSTATUS status = StrataSendSyncIoctl(Device, IOCTL_DISK_GET_PARTITION_INFO_EX, NULL, 0u, &info,
                                          sizeof(info), &bytes);
    if (!NT_SUCCESS(status) || bytes < sizeof(info) || info.PartitionStyle != PARTITION_STYLE_GPT) {
        return FALSE;
    }

    if (RtlCompareMemory(&info.Gpt.PartitionType, kStoreTypeGuid, sizeof(kStoreTypeGuid)) ==
        sizeof(kStoreTypeGuid)) {
        *OutIsCbtStore = TRUE;
    }

    RtlCopyMemory(OutPartGuid, &info.Gpt.PartitionId, 16u);
    if (StrataStoreGuidIsZero(OutPartGuid)) {
        RtlZeroMemory(OutPartGuid, 16u);
        return FALSE;
    }
    return TRUE;
}

_Use_decl_annotations_ VOID StrataReconcileVolumeSize(PSTRATA_VOLUME_CTX Vol)
{
    if (g_Global.PassthroughMode || ReadAcquire(&g_Global.ShuttingDown) != 0 ||
        ReadAcquire(&Vol->TrackingEligible) <= 0) {
        return;
    }

    BOOLEAN activated = FALSE;
    BOOLEAN toreDownActive = FALSE;
    STRATA_BITMAP_STATE *oldState = NULL;
    STRATA_BITMAP_STATE *unusedNew = NULL;
    UCHAR queriedGptGuid[16] = {0};
    BOOLEAN haveQueriedGptGuid = FALSE;
    BOOLEAN isCbtStore = FALSE;

    StrataLockReconcile(Vol);

    /* Hold TeardownRundown across lower-stack IOCTLs so WDFIOTARGET cannot tear down. */
    PEX_RUNDOWN_REF_CACHE_AWARE rundown = Vol->TeardownRundown;
    if (ReadAcquire(&g_Global.ShuttingDown) != 0 || ReadAcquire(&Vol->TrackingEligible) <= 0 ||
        rundown == NULL || !ExAcquireRundownProtectionCacheAware(rundown)) {
        StrataUnlockReconcile(Vol);
        return;
    }

    ULONG64 curSize = 0ULL;
    NTSTATUS lenStatus = StrataQueryVolumeLength(Vol->Device, &curSize);
    if (NT_SUCCESS(lenStatus) && !Vol->HasGptPartitionGuid) {
        haveQueriedGptGuid = StrataQueryPartitionInfoEx(Vol->Device, queriedGptGuid, &isCbtStore);
    }
    /* Release rundown before StateLock; SelfManagedIoCleanup waits on rundown under StateLock. */
    ExReleaseRundownProtectionCacheAware(rundown);
    if (isCbtStore) {
        Vol->IsCbtStore = TRUE;
        WriteRelease(&Vol->TrackingEligible, -1);
        StrataUnlockReconcile(Vol);
        return;
    }
    if (!NT_SUCCESS(lenStatus)) {
        StrataUnlockReconcile(Vol);
        return;
    }

    StrataLockVolumeState(Vol);
    if (ReadAcquire(&g_Global.ShuttingDown) != 0 || ReadAcquire(&Vol->TrackingEligible) <= 0) {
        StrataUnlockVolumeState(Vol);
        StrataUnlockReconcile(Vol);
        return;
    }
    if (haveQueriedGptGuid && !Vol->HasGptPartitionGuid) {
        RtlCopyMemory(Vol->GptPartitionGuid, queriedGptGuid, sizeof(Vol->GptPartitionGuid));
        Vol->HasGptPartitionGuid = TRUE;
    }
    const STRATA_BITMAP_STATE *cur =
        (const STRATA_BITMAP_STATE *)ReadPointerAcquire(&Vol->ActiveState);
    BOOLEAN needsAlloc = (cur == NULL) || (cur->VolumeSizeBytes != curSize);
    StrataUnlockVolumeState(Vol);

    if (!needsAlloc) {
        StrataUnlockReconcile(Vol);
        return;
    }

    STRATA_BITMAP_STATE *newState = NULL;
    NTSTATUS allocStatus =
        StrataAllocBitmapState(curSize, STRATA_VOL_FLAG_RESYNC_REQUIRED, &newState);
    if (!NT_SUCCESS(allocStatus)) {
        /*
         * Fail open instead of retaining a stale-sized ActiveState (which lets ACK_COMMIT clear
         * RESYNC_REQUIRED, pins NonPagedPoolNx, risks stale Model 1B persistence, and storms
         * ResizeWorkItem on out-of-range writes/DSM). Drain under StateLock before freeing so a
         * single retry can reuse the old bitmap's pool reservation under the 512 MiB global cap.
         */
        STRATA_BITMAP_STATE *tornDown = NULL;
        StrataLockVolumeState(Vol);
        tornDown = (STRATA_BITMAP_STATE *)ReadPointerAcquire(&Vol->ActiveState);
        if (tornDown != NULL) {
            (VOID) InterlockedExchangePointer(&Vol->ActiveState, NULL);
            Vol->OwnerFile = NULL;
            Vol->PersistedOnBoot = FALSE;
            WriteRelease(&Vol->UntrackedWriteObserved, 1);
            WriteRelease(&Vol->Suppressed, 0);
            StrataDrainWritePath(Vol);
        }
        StrataUnlockVolumeState(Vol);

        if (tornDown != NULL) {
            toreDownActive = TRUE;
            StrataFreeBitmapState(tornDown);
            if (ReadAcquire(&g_Global.ShuttingDown) == 0 &&
                ReadAcquire(&Vol->TrackingEligible) > 0) {
                allocStatus =
                    StrataAllocBitmapState(curSize, STRATA_VOL_FLAG_RESYNC_REQUIRED, &newState);
            }
        }
    }

    if (NT_SUCCESS(allocStatus) && newState != NULL) {
        UCHAR freshCid[16];
        StrataGenerateRandomId(freshCid);

        StrataLockVolumeState(Vol);
        if (ReadAcquire(&g_Global.ShuttingDown) != 0 || ReadAcquire(&Vol->TrackingEligible) <= 0) {
            unusedNew = newState;
        } else {
            STRATA_BITMAP_STATE *existing =
                (STRATA_BITMAP_STATE *)ReadPointerAcquire(&Vol->ActiveState);
            if (existing == NULL) {
                RtlCopyMemory(Vol->ContinuityId, freshCid, sizeof(Vol->ContinuityId));
                Vol->PersistedOnBoot = FALSE;
                WritePointerRelease(&Vol->ActiveState, newState);
                /* Drain pre-activation writers so any racing untracked write publishes
                 * UntrackedWriteObserved. */
                StrataDrainWritePath(Vol);
                activated = TRUE;
            } else if (existing->VolumeSizeBytes != curSize) {
                /* Publish newState and drain old writers BEFORE CopyForResize reads existing. */
                WritePointerRelease(&Vol->ActiveState, newState);
                StrataDrainWritePath(Vol);
                StrataCbtCopyForResize(newState, existing);
                RtlCopyMemory(Vol->ContinuityId, freshCid, sizeof(Vol->ContinuityId));
                Vol->PersistedOnBoot = FALSE;
                if (ReadAcquire(&Vol->Suppressed) == 0) {
                    Vol->OwnerFile = NULL;
                }
                oldState = existing;
            } else {
                unusedNew = newState;
            }
        }
        StrataUnlockVolumeState(Vol);
    }
    StrataUnlockReconcile(Vol);

    if (unusedNew != NULL) {
        StrataFreeBitmapState(unusedNew);
    }

    if (activated) {
        BOOLEAN shouldTryMerge = FALSE;
        /*
         * Hold TeardownRundown across VolumeList insertion so StrataEvtSelfManagedIoCleanup
         * cannot finish unlinking before a late activation inserts Vol.
         */
        if (ExAcquireRundownProtectionCacheAware(rundown)) {
            /* Assign InstanceId under VolumeListLock so VolumeList stays sorted by ascending ID. */
            WdfWaitLockAcquire(g_Global.VolumeListLock, NULL);
            if (!Vol->InVolumeList && ReadAcquire(&Vol->TrackingEligible) > 0 &&
                ReadPointerAcquire(&Vol->ActiveState) != NULL) {
                Vol->InstanceId = (ULONG64)InterlockedIncrement64(&g_Global.NextInstanceId);
                InsertTailList(&g_Global.VolumeList, &Vol->ListEntry);
                g_Global.AttachedVolumeCount++;
                Vol->InVolumeList = TRUE;
            }
            WdfWaitLockRelease(g_Global.VolumeListLock);
            ExReleaseRundownProtectionCacheAware(rundown);
            shouldTryMerge = TRUE;
        }

        if (shouldTryMerge) {
            /* Merge any unconsumed boot-time Model 1B entry outside ReconcileLock/VolumeListLock
             * and TeardownRundown. */
            StrataStoreTryMergeVolume(Vol);
        }
    } else if (toreDownActive) {
        WdfWaitLockAcquire(g_Global.VolumeListLock, NULL);
        if (Vol->InVolumeList && ReadPointerAcquire(&Vol->ActiveState) == NULL) {
            RemoveEntryList(&Vol->ListEntry);
            InitializeListHead(&Vol->ListEntry);
            if (g_Global.AttachedVolumeCount > 0u) {
                g_Global.AttachedVolumeCount--;
            }
            Vol->InVolumeList = FALSE;
        }
        WdfWaitLockRelease(g_Global.VolumeListLock);
    }

    if (oldState != NULL) {
        StrataFreeBitmapState(oldState);
    }
}

_Use_decl_annotations_ NTSTATUS StrataEvtDeviceAdd(WDFDRIVER Driver, PWDFDEVICE_INIT DeviceInit)
{
    UNREFERENCED_PARAMETER(Driver);
    WdfFdoInitSetFilter(DeviceInit);

    NTSTATUS status = WdfDeviceInitAssignWdmIrpPreprocessCallback(DeviceInit, StrataPreprocessWrite,
                                                                  IRP_MJ_WRITE, NULL, 0u);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = WdfDeviceInitAssignWdmIrpPreprocessCallback(DeviceInit, StrataPreprocessDeviceControl,
                                                         IRP_MJ_DEVICE_CONTROL, NULL, 0u);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDeviceSelfManagedIoInit = StrataEvtSelfManagedIoInit;
    pnp.EvtDeviceSelfManagedIoCleanup = StrataEvtSelfManagedIoCleanup;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnp);

    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, STRATA_VOLUME_CTX);
    attrs.EvtDestroyCallback = StrataEvtVolumeDestroy;

    WDFDEVICE device = NULL;
    status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WdfDeviceSetSpecialFileSupport(device, WdfSpecialFilePaging, TRUE);
    WdfDeviceSetSpecialFileSupport(device, WdfSpecialFileHibernation, TRUE);
    WdfDeviceSetSpecialFileSupport(device, WdfSpecialFileDump, TRUE);
    WdfDeviceSetSpecialFileSupport(device, WdfSpecialFileBoot, TRUE);

    PSTRATA_VOLUME_CTX vol = StrataGetVolumeCtx(device);
    vol->Device = device;
    InitializeListHead(&vol->ListEntry);
    KeInitializeMutex(&vol->StateLock, 0u);
    KeInitializeMutex(&vol->ReconcileLock, 0u);

    /* Never fail DeviceAdd on OOM after WdfDeviceCreate (fail open to avoid boot 0x7B). */
    if (g_Global.PassthroughMode) {
        WriteRelease(&vol->TrackingEligible, -1);
        return STATUS_SUCCESS;
    }

    ULONG cpuCount = KeQueryMaximumProcessorCountEx(ALL_PROCESSOR_GROUPS);
    if (cpuCount == 0u) {
        WriteRelease(&vol->TrackingEligible, -1);
        return STATUS_SUCCESS;
    }

    SIZE_T slotsBytes = 0u;
    if (!NT_SUCCESS(RtlSizeTMult((SIZE_T)cpuCount, sizeof(STRATA_CPU_SLOT), &slotsBytes))) {
        WriteRelease(&vol->TrackingEligible, -1);
        return STATUS_SUCCESS;
    }

    PSTRATA_CPU_SLOT slots = (PSTRATA_CPU_SLOT)ExAllocatePool2(
        POOL_FLAG_NON_PAGED | POOL_FLAG_CACHE_ALIGNED, slotsBytes, STRATA_POOL_TAG);
    if (slots == NULL) {
        WriteRelease(&vol->TrackingEligible, -1);
        return STATUS_SUCCESS;
    }

    SIZE_T rundownBytes = ExSizeOfRundownProtectionCacheAware();
    if (rundownBytes == 0u) {
        ExFreePoolWithTag(slots, STRATA_POOL_TAG);
        WriteRelease(&vol->TrackingEligible, -1);
        return STATUS_SUCCESS;
    }

    /* NonPagedNx pool allocation lets EvtDestroyCallback free TeardownRundown at <= DISPATCH. */
    PEX_RUNDOWN_REF_CACHE_AWARE rundown = (PEX_RUNDOWN_REF_CACHE_AWARE)ExAllocatePool2(
        POOL_FLAG_NON_PAGED | POOL_FLAG_CACHE_ALIGNED, rundownBytes, STRATA_POOL_TAG);
    if (rundown == NULL) {
        ExFreePoolWithTag(slots, STRATA_POOL_TAG);
        WriteRelease(&vol->TrackingEligible, -1);
        return STATUS_SUCCESS;
    }
    ExInitializeRundownProtectionCacheAware(rundown, rundownBytes);

    WDF_WORKITEM_CONFIG wiCfg;
    WDF_WORKITEM_CONFIG_INIT(&wiCfg, StrataResizeWorkItem);
    wiCfg.AutomaticSerialization = FALSE;
    WDF_OBJECT_ATTRIBUTES childAttrs;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&childAttrs, STRATA_RESIZE_WORKITEM_CTX);
    childAttrs.ParentObject = device;
    WDFWORKITEM wi = NULL;
    status = WdfWorkItemCreate(&wiCfg, &childAttrs, &wi);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(rundown, STRATA_POOL_TAG);
        ExFreePoolWithTag(slots, STRATA_POOL_TAG);
        WriteRelease(&vol->TrackingEligible, -1);
        return STATUS_SUCCESS;
    }
    StrataGetResizeWorkItemCtx(wi)->VolumeDevice = device;

    vol->CpuSlots = slots;
    vol->CpuCount = cpuCount;
    vol->TeardownRundown = rundown;
    vol->ResizeWorkItem = wi;
    return STATUS_SUCCESS;
}

_Use_decl_annotations_ NTSTATUS StrataEvtSelfManagedIoInit(WDFDEVICE Device)
{
    PSTRATA_VOLUME_CTX vol = StrataGetVolumeCtx(Device);
    if (ReadAcquire(&vol->TrackingEligible) != 0) {
        return STATUS_SUCCESS;
    }

    /* Fail open to passthrough on removable media, missing resources, or offline/OOM states. */
    if (g_Global.PassthroughMode || vol->TeardownRundown == NULL || vol->CpuSlots == NULL ||
        vol->ResizeWorkItem == NULL || StrataIsRemovableBus(Device)) {
        WriteRelease(&vol->TrackingEligible, -1);
        return STATUS_SUCCESS;
    }

    UCHAR gptGuid[16] = {0};
    BOOLEAN isCbtStore = FALSE;
    BOOLEAN hasGpt = StrataQueryPartitionInfoEx(Device, gptGuid, &isCbtStore);
    if (isCbtStore) {
        /* Never track the Model 1B persistence partition itself. */
        vol->IsCbtStore = TRUE;
        WriteRelease(&vol->TrackingEligible, -1);
        return STATUS_SUCCESS;
    }

    if (vol->PdoName.Buffer == NULL && !NT_SUCCESS(StrataQueryPdoName(Device, &vol->PdoName))) {
        WriteRelease(&vol->TrackingEligible, -1);
        return STATUS_SUCCESS;
    }

    if (hasGpt) {
        RtlCopyMemory(vol->GptPartitionGuid, gptGuid, sizeof(vol->GptPartitionGuid));
        vol->HasGptPartitionGuid = TRUE;
    }

    /* Publish TrackingEligible before sizing so an arriving VOLUME_ONLINE cannot be missed. */
    WriteRelease(&vol->TrackingEligible, 1);
    StrataReconcileVolumeSize(vol);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_ VOID StrataEvtSelfManagedIoCleanup(WDFDEVICE Device)
{
    PSTRATA_VOLUME_CTX vol = StrataGetVolumeCtx(Device);

    StrataLockVolumeState(vol);
    if (ReadAcquire(&vol->ShutdownPersisted) != 0 && !StrataStoreIsShutdownInvalidated()) {
        /*
         * Drop StateLock to preserve g_Store.Lock -> vol->StateLock while ensuring
         * ShutdownInvalidated = 1 (and durable CONSUMED flush) strictly precedes
         * TrackingEligible = -1 and PostShutdownWorkItem flush.
         */
        StrataUnlockVolumeState(vol);
        StrataStoreInvalidateForTeardown();
        StrataLockVolumeState(vol);
    }
    WriteRelease(&vol->TrackingEligible, -1);
    WriteRelease(&vol->ShutdownPersisted, 0);
    STRATA_BITMAP_STATE *oldState = (STRATA_BITMAP_STATE *)ReadPointerAcquire(&vol->ActiveState);
    (VOID) InterlockedExchangePointer(&vol->ActiveState, NULL);
    if (vol->TeardownRundown != NULL && !vol->TeardownDrained) {
        vol->TeardownDrained = TRUE;
        ExWaitForRundownProtectionReleaseCacheAware(vol->TeardownRundown);
        ExRundownCompletedCacheAware(vol->TeardownRundown);
    }
    vol->OwnerFile = NULL;
    WriteRelease(&vol->Suppressed, 0);
    StrataUnlockVolumeState(vol);

    /*
     * TeardownRundown is now permanently run down, so no new ResizeWorkItem can be enqueued.
     * Flush outside StateLock because StrataResizeWorkItem acquires ReconcileLock and StateLock.
     */
    if (vol->ResizeWorkItem != NULL) {
        WdfWorkItemFlush(vol->ResizeWorkItem);
    }
    /* Drain any post-shutdown deferred IRPs before KMDF detaches this filter device. */
    StrataStoreFlushPostShutdownWorkItem();

    WdfWaitLockAcquire(g_Global.VolumeListLock, NULL);
    if (vol->InVolumeList) {
        RemoveEntryList(&vol->ListEntry);
        InitializeListHead(&vol->ListEntry);
        if (g_Global.AttachedVolumeCount > 0u) {
            g_Global.AttachedVolumeCount--;
        }
        vol->InVolumeList = FALSE;
    }
    WdfWaitLockRelease(g_Global.VolumeListLock);

    if (oldState != NULL) {
        StrataFreeBitmapState(oldState);
    }
}

_Use_decl_annotations_ VOID StrataEvtVolumeDestroy(WDFOBJECT Object)
{
    PSTRATA_VOLUME_CTX vol = StrataGetVolumeCtx(Object);
    STRATA_BITMAP_STATE *state =
        (STRATA_BITMAP_STATE *)InterlockedExchangePointer(&vol->ActiveState, NULL);
    if (state != NULL) {
        StrataFreeBitmapState(state);
    }
    if (vol->TeardownRundown != NULL) {
        ExFreePoolWithTag(vol->TeardownRundown, STRATA_POOL_TAG);
        vol->TeardownRundown = NULL;
    }
    if (vol->PdoName.Buffer != NULL) {
        ExFreePoolWithTag(vol->PdoName.Buffer, STRATA_POOL_TAG);
        RtlZeroMemory(&vol->PdoName, sizeof(vol->PdoName));
    }
    if (vol->CpuSlots != NULL) {
        ExFreePoolWithTag(vol->CpuSlots, STRATA_POOL_TAG);
        vol->CpuSlots = NULL;
        vol->CpuCount = 0u;
    }
}

_Use_decl_annotations_ VOID StrataResizeWorkItem(WDFWORKITEM WorkItem)
{
    PSTRATA_VOLUME_CTX vol = StrataGetVolumeCtx(StrataGetResizeWorkItemCtx(WorkItem)->VolumeDevice);
    InterlockedExchange(&vol->ResizePending, 0);
    StrataReconcileVolumeSize(vol);
}

_IRQL_requires_max_(DISPATCH_LEVEL) STRATA_INLINE VOID
StrataMarkWriteInState(_Inout_ PSTRATA_VOLUME_CTX Vol, _Inout_ STRATA_BITMAP_STATE *State,
                       _In_ LONGLONG Offset, _In_ ULONG Length)
{
    if (ReadAcquire(&g_Global.ShuttingDown) != 0) {
        /* Fail closed to CONSUMED if any write races with LastChanceShutdown. */
        StrataCbtMarkResyncRequired(State);
    }
    if (Offset < 0) {
        StrataCbtMarkResyncRequired(State);
        return;
    }
    if (StrataCbtMarkRange(State, (STRATA_U64)Offset, (STRATA_U64)Length)) {
        StrataEnqueueResize(Vol);
    }
}

_Use_decl_annotations_ NTSTATUS StrataPreprocessWrite(WDFDEVICE Device, PIRP Irp)
{
    PSTRATA_VOLUME_CTX vol = StrataGetVolumeCtx(Device);
    BOOLEAN needPostShutdownInvalidate = FALSE;
    if (!g_Global.PassthroughMode && ReadAcquire(&vol->TrackingEligible) >= 0 &&
        ReadAcquire(&vol->Suppressed) == 0) {
        PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
        ULONG len = irpSp->Parameters.Write.Length;
        if (len > 0u) {
            LONGLONG offset = irpSp->Parameters.Write.ByteOffset.QuadPart;
            STRATA_WRITE_GUARD guard = {0};
            if (StrataAcquireWriteRundown(vol, &guard)) {
                if (ReadAcquire(&vol->Suppressed) == 0) {
                    STRATA_BITMAP_STATE *state =
                        (STRATA_BITMAP_STATE *)ReadPointerAcquire(&vol->ActiveState);
                    if (state != NULL) {
                        StrataMarkWriteInState(vol, state, offset, len);
                        if (ReadAcquire(&g_Global.ShuttingDown) != 0 &&
                            ReadAcquire(&vol->ShutdownPersisted) != 0) {
                            /* Publish inside WriteRundown so post-commit drain observes it. */
                            (VOID) InterlockedExchange(&g_Global.PostShutdownWriteSeen, 1);
                            needPostShutdownInvalidate = TRUE;
                        }
                    } else if (ReadAcquire(&vol->UntrackedWriteObserved) == 0) {
                        WriteRelease(&vol->UntrackedWriteObserved, 1);
                    }
                }
                StrataReleaseWriteRundown(vol, &guard);
            }
        }
    }
    /* Outside WriteRundown (zero locks held): invalidate slot BEFORE write reaches disk. */
    if (needPostShutdownInvalidate && StrataStoreNeedsPostShutdownInvalidate()) {
        return StrataStoreInvalidateOrDeferIrp(Device, Irp);
    }
    IoSkipCurrentIrpStackLocation(Irp);
    return WdfDeviceWdmDispatchPreprocessedIrp(Device, Irp);
}

_Must_inspect_result_ _IRQL_requires_max_(DISPATCH_LEVEL) static BOOLEAN
StrataHandleDsmAttributes(_Inout_ PSTRATA_VOLUME_CTX Vol, _In_ PIRP Irp,
                          _In_ PIO_STACK_LOCATION IrpSp)
{
    if (ReadAcquire(&Vol->TrackingEligible) < 0 || ReadAcquire(&Vol->Suppressed) != 0) {
        return FALSE;
    }

    ULONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    if (Irp->AssociatedIrp.SystemBuffer == NULL || inLen < sizeof(DEVICE_DSM_INPUT)) {
        return FALSE;
    }
    const DEVICE_DSM_INPUT *dsm = (const DEVICE_DSM_INPUT *)Irp->AssociatedIrp.SystemBuffer;
    if (dsm->Action == DeviceDsmAction_None || IsDsmActionNonDestructive(dsm->Action)) {
        return FALSE;
    }

    BOOLEAN entireRange =
        ((dsm->Flags & DEVICE_DSM_FLAG_ENTIRE_DATA_SET_RANGE) != 0u) ? TRUE : FALSE;
    if (!entireRange && dsm->DataSetRangesLength == 0u && dsm->Action == DeviceDsmAction_Trim) {
        return FALSE;
    }

    BOOLEAN needPostShutdownInvalidate = FALSE;
    STRATA_WRITE_GUARD guard = {0};
    if (!StrataAcquireWriteRundown(Vol, &guard)) {
        return FALSE;
    }
    if (ReadAcquire(&Vol->Suppressed) == 0) {
        STRATA_BITMAP_STATE *state = (STRATA_BITMAP_STATE *)ReadPointerAcquire(&Vol->ActiveState);
        if (state == NULL) {
            if (ReadAcquire(&Vol->UntrackedWriteObserved) == 0) {
                WriteRelease(&Vol->UntrackedWriteObserved, 1);
            }
        } else {
            if (ReadAcquire(&g_Global.ShuttingDown) != 0) {
                /* Fail closed to CONSUMED if any destructive DSM/TRIM races with
                 * LastChanceShutdown. */
                StrataCbtMarkResyncRequired(state);
                if (ReadAcquire(&Vol->ShutdownPersisted) != 0) {
                    /* Publish before releasing WriteRundown so post-commit drain observes it. */
                    (VOID) InterlockedExchange(&g_Global.PostShutdownWriteSeen, 1);
                    needPostShutdownInvalidate = TRUE;
                }
            }
            BOOLEAN overflow = FALSE;
            if (entireRange) {
                /* Avoid O(N) whole-volume bitmap marking at DISPATCH_LEVEL (DPC watchdog risk). */
                StrataCbtMarkResyncRequired(state);
            } else if (dsm->DataSetRangesLength == 0u ||
                       dsm->DataSetRangesOffset < sizeof(DEVICE_DSM_INPUT) ||
                       dsm->DataSetRangesLength < sizeof(DEVICE_DSM_RANGE) ||
                       (dsm->DataSetRangesLength % sizeof(DEVICE_DSM_RANGE)) != 0u ||
                       dsm->DataSetRangesOffset > inLen ||
                       dsm->DataSetRangesLength > inLen - dsm->DataSetRangesOffset) {
                StrataCbtMarkResyncRequired(state);
            } else {
                const UCHAR *base =
                    (const UCHAR *)Irp->AssociatedIrp.SystemBuffer + dsm->DataSetRangesOffset;
                ULONG count = dsm->DataSetRangesLength / (ULONG)sizeof(DEVICE_DSM_RANGE);
                ULONG64 wordsMarked = 0ULL;
                BOOLEAN hadValidRange = FALSE;
                BOOLEAN failedClosed = FALSE;

                for (ULONG i = 0u; i < count; i++) {
                    DEVICE_DSM_RANGE range;
                    RtlCopyMemory(&range, base + ((SIZE_T)i * sizeof(DEVICE_DSM_RANGE)),
                                  sizeof(range));
                    if (range.StartingOffset < 0) {
                        StrataCbtMarkResyncRequired(state);
                        failedClosed = TRUE;
                        break;
                    }
                    if (range.LengthInBytes == 0ULL) {
                        if (wordsMarked >= STRATA_DSM_MAX_WORDS) {
                            StrataCbtMarkResyncRequired(state);
                            failedClosed = TRUE;
                            break;
                        }
                        wordsMarked++;
                        continue;
                    }
                    hadValidRange = TRUE;

                    STRATA_U64 startByte = (STRATA_U64)range.StartingOffset;
                    STRATA_U64 volSize = state->VolumeSizeBytes;
                    STRATA_U64 rangeWords = 1ULL;
                    if (startByte < volSize && state->BlockCount > 0ULL) {
                        STRATA_U64 endByte = (range.LengthInBytes <= volSize - startByte)
                                                 ? (startByte + range.LengthInBytes)
                                                 : volSize;
                        STRATA_U64 firstWord = startByte >> (STRATA_CBT_BLOCK_SHIFT + 6u);
                        STRATA_U64 lastBlock = (endByte - 1ULL) >> STRATA_CBT_BLOCK_SHIFT;
                        if (lastBlock >= state->BlockCount) {
                            lastBlock = state->BlockCount - 1ULL;
                        }
                        STRATA_U64 lastWord = lastBlock >> 6u;
                        if (lastWord >= firstWord) {
                            rangeWords = (lastWord - firstWord) + 1ULL;
                        }
                    }
                    if (rangeWords > STRATA_DSM_MAX_WORDS - wordsMarked) {
                        StrataCbtMarkResyncRequired(state);
                        if (startByte >= volSize || range.LengthInBytes > volSize - startByte) {
                            overflow = TRUE;
                        }
                        failedClosed = TRUE;
                        break;
                    }
                    wordsMarked += rangeWords;

                    if (StrataCbtMarkRange(state, startByte, range.LengthInBytes)) {
                        overflow = TRUE;
                    }
                }

                if (!failedClosed && !hadValidRange && dsm->Action != DeviceDsmAction_Trim) {
                    StrataCbtMarkResyncRequired(state);
                }
            }
            if (overflow) {
                StrataEnqueueResize(Vol);
            }
        }
    }
    StrataReleaseWriteRundown(Vol, &guard);
    return needPostShutdownInvalidate;
}

#if defined(IOCTL_STORAGE_MANAGE_BYPASS_IO) && defined(STORAGE_SUPPORTED_FEATURES_BYPASS_IO)
_Must_inspect_result_ _IRQL_requires_max_(DISPATCH_LEVEL) static BOOLEAN
StrataTryVetoBypassIo(_Inout_ PIRP Irp, _In_ PIO_STACK_LOCATION IrpSp, _Out_ NTSTATUS *OutStatus)
{
    static const WCHAR kDriverName[] = L"strata_drv.sys";
    static const WCHAR kReason[] = L"Write BypassIO unsupported by Strata CBT";
    C_ASSERT((RTL_NUMBER_OF(kDriverName) - 1u <= 32u) && (RTL_NUMBER_OF(kReason) - 1u <= 128u));

    *OutStatus = STATUS_SUCCESS;

    ULONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen = IrpSp->Parameters.DeviceIoControl.OutputBufferLength;
    if (Irp->AssociatedIrp.SystemBuffer == NULL || inLen < sizeof(BPIO_INPUT)) {
        return FALSE;
    }

    /*
     * METHOD_BUFFERED aliases input and output; snapshot inputs before writing output.
     * WDK 10.0.26100 ntddstor.h only enumerates BPIO_OP_ENABLE/DISABLE/QUERY while Windows 11
     * 22H2+ dispatches pause/resume/get-info via the matching FS_BPIO_OP_* values in ntifs.h.
     */
    const BPIO_INPUT *in = (const BPIO_INPUT *)Irp->AssociatedIrp.SystemBuffer;
    BPIO_OPERATIONS op = in->Operation;
    BPIO_INFLAGS inFlags = in->InFlags;
    ULONG opVal = (ULONG)op;
    if (op == BPIO_OP_DISABLE || opVal == (ULONG)FS_BPIO_OP_VOLUME_STACK_PAUSE ||
        opVal == (ULONG)FS_BPIO_OP_VOLUME_STACK_RESUME || opVal == (ULONG)FS_BPIO_OP_STREAM_PAUSE ||
        opVal == (ULONG)FS_BPIO_OP_STREAM_RESUME || opVal == (ULONG)FS_BPIO_OP_GET_INFO ||
        ((op == BPIO_OP_ENABLE || op == BPIO_OP_QUERY) && inFlags == BPIO_INFL_NONE)) {
        return FALSE;
    }

    /* Unknown future BPIO_OPERATIONS may use a different output layout; fail closed untouched. */
    if (op != BPIO_OP_ENABLE && op != BPIO_OP_QUERY) {
        Irp->IoStatus.Status = STATUS_NOT_SUPPORTED;
        Irp->IoStatus.Information = 0u;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        *OutStatus = STATUS_NOT_SUPPORTED;
        return TRUE;
    }

    if (outLen < sizeof(BPIO_OUTPUT)) {
        Irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
        Irp->IoStatus.Information = 0u;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        *OutStatus = STATUS_BUFFER_TOO_SMALL;
        return TRUE;
    }

    PBPIO_OUTPUT out = (PBPIO_OUTPUT)Irp->AssociatedIrp.SystemBuffer;
    RtlZeroMemory(out, sizeof(BPIO_OUTPUT));
    out->Version = sizeof(BPIO_OUTPUT);
    out->Size = sizeof(BPIO_OUTPUT);
    out->Operation = op;
    out->OutFlags = BPIO_OUTFL_NONE;

    PBPIO_RESULTS res = (op == BPIO_OP_QUERY) ? &out->Query : &out->Enable;
    res->OpStatus = STATUS_NOT_SUPPORTED;
    res->FailingDriverNameLen = (USHORT)(RTL_NUMBER_OF(kDriverName) - 1u);
    RtlCopyMemory(res->FailingDriverName, kDriverName,
                  (SIZE_T)res->FailingDriverNameLen * sizeof(WCHAR));
    res->FailureReasonLen = (USHORT)(RTL_NUMBER_OF(kReason) - 1u);
    RtlCopyMemory(res->FailureReason, kReason, (SIZE_T)res->FailureReasonLen * sizeof(WCHAR));

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = sizeof(BPIO_OUTPUT);
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return TRUE;
}
#endif

static IO_COMPLETION_ROUTINE StrataVolumeChangeCompletion;
static IO_COMPLETION_ROUTINE StrataSyncVolumeChangeCompletion;

_Use_decl_annotations_ static NTSTATUS StrataSyncVolumeChangeCompletion(PDEVICE_OBJECT DeviceObject,
                                                                        PIRP Irp, PVOID Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Irp);

    if (Context != NULL) {
        (VOID) KeSetEvent((PKEVENT)Context, IO_NO_INCREMENT, FALSE);
    }
    return STATUS_MORE_PROCESSING_REQUIRED;
}

_Use_decl_annotations_ static NTSTATUS StrataVolumeChangeCompletion(PDEVICE_OBJECT DeviceObject,
                                                                    PIRP Irp, PVOID Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    if (Irp->PendingReturned) {
        IoMarkIrpPending(Irp);
    }

    if (Context != NULL) {
        WDFDEVICE device = (WDFDEVICE)Context;
        PSTRATA_VOLUME_CTX vol = StrataGetVolumeCtx(device);
        if (NT_SUCCESS(Irp->IoStatus.Status)) {
            if (vol->IsCbtStore) {
                StrataStoreScheduleProbe();
            } else {
                PEX_RUNDOWN_REF_CACHE_AWARE rundown = vol->TeardownRundown;
                if (rundown != NULL && ExAcquireRundownProtectionCacheAware(rundown)) {
                    StrataEnqueueResize(vol);
                    ExReleaseRundownProtectionCacheAware(rundown);
                }
            }
        }
        WdfObjectDereference(device);
    }

    return STATUS_CONTINUE_COMPLETION;
}

_Use_decl_annotations_ NTSTATUS StrataPreprocessDeviceControl(WDFDEVICE Device, PIRP Irp)
{
    PSTRATA_VOLUME_CTX vol = StrataGetVolumeCtx(Device);
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    ULONG ioctl = irpSp->Parameters.DeviceIoControl.IoControlCode;

    switch (ioctl) {
    case IOCTL_VOLSNAP_FLUSH_AND_HOLD_WRITES:
        if (!g_Global.PassthroughMode && ReadPointerAcquire(&vol->ActiveState) != NULL) {
            InterlockedIncrement64(&vol->VolsnapFlushSeq);
            STRATA_WRITE_GUARD guard = {0};
            if (StrataAcquireWriteRundown(vol, &guard)) {
                STRATA_BITMAP_STATE *state =
                    (STRATA_BITMAP_STATE *)ReadPointerAcquire(&vol->ActiveState);
                if (state != NULL) {
                    (VOID) StrataCbtOnVolsnapFlush(state);
                }
                StrataReleaseWriteRundown(vol, &guard);
            }
        }
        break;

    case IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES:
        if (!g_Global.PassthroughMode && StrataHandleDsmAttributes(vol, Irp, irpSp) &&
            StrataStoreNeedsPostShutdownInvalidate()) {
            /* Outside WriteRundown (zero locks held): invalidate slot BEFORE DSM reaches disk. */
            return StrataStoreInvalidateOrDeferIrp(Device, Irp);
        }
        break;

#if defined(IOCTL_STORAGE_MANAGE_BYPASS_IO) && defined(STORAGE_SUPPORTED_FEATURES_BYPASS_IO)
    case IOCTL_STORAGE_MANAGE_BYPASS_IO:
        if (!g_Global.PassthroughMode) {
            NTSTATUS vetoStatus = STATUS_SUCCESS;
            if (StrataTryVetoBypassIo(Irp, irpSp, &vetoStatus)) {
                return vetoStatus;
            }
        }
        break;
#endif

    case IOCTL_DISK_UPDATE_DRIVE_SIZE:
    case IOCTL_VOLUME_ONLINE:
    case IOCTL_VOLUME_POST_ONLINE:
        if (!g_Global.PassthroughMode &&
            (ReadAcquire(&vol->TrackingEligible) > 0 ||
             (vol->IsCbtStore &&
              (ioctl == IOCTL_VOLUME_ONLINE || ioctl == IOCTL_VOLUME_POST_ONLINE)))) {
            /*
             * Activate ActiveState and merge any boot-time Model 1B bitmap synchronously BEFORE
             * IOCTL_VOLUME_ONLINE returns to MountMgr/filesystems, preventing mount-time writes
             * from racing ahead of an async resize work item and raising UntrackedWriteObserved.
             */
            if (!vol->IsCbtStore &&
                (ioctl == IOCTL_VOLUME_ONLINE || ioctl == IOCTL_VOLUME_POST_ONLINE) &&
                ReadPointerAcquire(&vol->ActiveState) == NULL &&
                KeGetCurrentIrql() == PASSIVE_LEVEL) {
                WDFIOTARGET target = WdfDeviceGetIoTarget(Device);
                PDEVICE_OBJECT lower =
                    (target != NULL) ? WdfIoTargetWdmGetTargetDeviceObject(target) : NULL;
                if (lower != NULL) {
                    KEVENT doneEvent;
                    KeInitializeEvent(&doneEvent, NotificationEvent, FALSE);
                    IoCopyCurrentIrpStackLocationToNext(Irp);
                    NTSTATUS syncCompStatus = IoSetCompletionRoutineEx(
                        WdfDeviceWdmGetDeviceObject(Device), Irp, StrataSyncVolumeChangeCompletion,
                        &doneEvent, TRUE, TRUE, TRUE);
                    if (NT_SUCCESS(syncCompStatus)) {
                        NTSTATUS lowerStatus = IoCallDriver(lower, Irp);
                        if (lowerStatus == STATUS_PENDING) {
                            (VOID) KeWaitForSingleObject(&doneEvent, Executive, KernelMode, FALSE,
                                                         NULL);
                        }
                        NTSTATUS finalStatus = Irp->IoStatus.Status;
                        if (NT_SUCCESS(finalStatus)) {
                            StrataReconcileVolumeSize(vol);
                        }
                        IoCompleteRequest(Irp, IO_NO_INCREMENT);
                        return finalStatus;
                    }
                }
            }
            WdfObjectReference(Device);
            IoCopyCurrentIrpStackLocationToNext(Irp);
            NTSTATUS compStatus =
                IoSetCompletionRoutineEx(WdfDeviceWdmGetDeviceObject(Device), Irp,
                                         StrataVolumeChangeCompletion, Device, TRUE, TRUE, TRUE);
            if (NT_SUCCESS(compStatus)) {
                return WdfDeviceWdmDispatchPreprocessedIrp(Device, Irp);
            }
            WdfObjectDereference(Device);
            if (vol->IsCbtStore) {
                StrataStoreScheduleProbe();
            } else {
                PEX_RUNDOWN_REF_CACHE_AWARE rundown = vol->TeardownRundown;
                if (rundown != NULL && ExAcquireRundownProtectionCacheAware(rundown)) {
                    StrataEnqueueResize(vol);
                    ExReleaseRundownProtectionCacheAware(rundown);
                }
            }
        }
        break;

    default:
        break;
    }

    IoSkipCurrentIrpStackLocation(Irp);
    return WdfDeviceWdmDispatchPreprocessedIrp(Device, Irp);
}
