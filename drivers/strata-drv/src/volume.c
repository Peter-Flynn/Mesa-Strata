/* SPDX-License-Identifier: CC0-1.0 */

#include "driver.h"

/* 5-second synchronous IOCTL timeout for volume geometry and bus-type queries. */
#define STRATA_IOCTL_TIMEOUT_SEC 5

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
    if (bitmapBytes > (STRATA_U64)MAXSIZE_T) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    /* Cache-line align dual-epoch backing storage behind the state header. */
    SIZE_T headerBytes = (sizeof(STRATA_BITMAP_STATE) + 63u) & ~(SIZE_T)63u;
    SIZE_T epochsBytes = 0u;
    SIZE_T totalBytes = 0u;
    if (!NT_SUCCESS(RtlSizeTMult((SIZE_T)bitmapBytes, 2u, &epochsBytes)) ||
        !NT_SUCCESS(RtlSizeTAdd(headerBytes, epochsBytes, &totalBytes))) {
        return STATUS_INTEGER_OVERFLOW;
    }

    STRATA_BITMAP_STATE *state =
        (STRATA_BITMAP_STATE *)ExAllocatePool2(POOL_FLAG_NON_PAGED, totalBytes, STRATA_POOL_TAG);
    if (state == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    STRATA_ATOMIC_U64 *backing = (STRATA_ATOMIC_U64 *)(PVOID)((PUCHAR)state + headerBytes);
    StrataCbtInitState(state, VolumeSizeBytes, blockCount, wordCount, bitmapBytes, backing,
                       InitialFlags);
    *OutState = state;
    return STATUS_SUCCESS;
}

_Use_decl_annotations_ VOID StrataFreeBitmapState(STRATA_BITMAP_STATE *State)
{
    ExFreePoolWithTag(State, STRATA_POOL_TAG);
}

_Use_decl_annotations_ VOID StrataDrainWritePath(PSTRATA_VOLUME_CTX Vol)
{
    ULONG oldSlot = (ULONG)ReadAcquire(&Vol->ActiveRundownSlot) & 1u;
    ULONG newSlot = oldSlot ^ 1u;

    /* Re-initialize idle slot and publish via Release before draining oldSlot. */
    ExReInitializeRundownProtectionCacheAware(Vol->WriteRundown[newSlot]);
    WriteRelease(&Vol->ActiveRundownSlot, (LONG)newSlot);
    ExWaitForRundownProtectionReleaseCacheAware(Vol->WriteRundown[oldSlot]);
    ExRundownCompletedCacheAware(Vol->WriteRundown[oldSlot]);
}

_Must_inspect_result_ _IRQL_requires_max_(DISPATCH_LEVEL) static BOOLEAN
StrataAcquireWriteRundown(_In_ PSTRATA_VOLUME_CTX Vol, _Out_ PULONG OutSlot)
{
    *OutSlot = 0u;
    for (;;) {
        if (ReadAcquire(&Vol->TrackingActive) == 0) {
            return FALSE;
        }
        ULONG slot = (ULONG)ReadAcquire(&Vol->ActiveRundownSlot) & 1u;
        if (ExAcquireRundownProtectionCacheAware(Vol->WriteRundown[slot])) {
            *OutSlot = slot;
            return TRUE;
        }
        /* Retry on the newly published slot during live drain; exit immediately on teardown. */
        if (ReadAcquire(&Vol->TrackingActive) == 0) {
            return FALSE;
        }
        YieldProcessor();
    }
}

_IRQL_requires_max_(DISPATCH_LEVEL) static VOID StrataEnqueueResize(_Inout_ PSTRATA_VOLUME_CTX Vol)
{
    if (ReadAcquire(&Vol->TrackingActive) != 0 &&
        InterlockedExchange(&Vol->ResizePending, 1) == 0) {
        WdfWorkItemEnqueue(Vol->ResizeWorkItem);
    }
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataSendSyncIoctl(_In_ WDFDEVICE Device, _In_ ULONG IoctlCode, _In_opt_ PVOID InBuf,
                    _In_ ULONG InLen, _Out_writes_bytes_all_(OutLen) PVOID OutBuf,
                    _In_ ULONG OutLen, _Out_ PULONG_PTR OutBytes)
{
    WDF_MEMORY_DESCRIPTOR inDesc;
    WDF_MEMORY_DESCRIPTOR outDesc;
    PWDF_MEMORY_DESCRIPTOR pIn = NULL;
    if (InBuf != NULL) {
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&inDesc, InBuf, InLen);
        pIn = &inDesc;
    }
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&outDesc, OutBuf, OutLen);

    WDF_REQUEST_SEND_OPTIONS opts;
    WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_SYNCHRONOUS);
    WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_SEC(STRATA_IOCTL_TIMEOUT_SEC));

    *OutBytes = 0u;
    return WdfIoTargetSendIoctlSynchronously(WdfDeviceGetIoTarget(Device), NULL, IoctlCode, pIn,
                                             &outDesc, &opts, OutBytes);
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
    if (!NT_SUCCESS(status) ||
        bytes < RTL_SIZEOF_THROUGH_FIELD(STORAGE_DEVICE_DESCRIPTOR, BusType)) {
        return FALSE;
    }
    return (BOOLEAN)(desc.BusType == BusTypeUsb || desc.BusType == BusTypeSd ||
                     (desc.BusType == BusTypeMmc && desc.RemovableMedia != FALSE));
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
    attrs.EvtCleanupCallback = StrataEvtVolumeCleanup;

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

    for (ULONG i = 0; i < 2u; i++) {
        vol->WriteRundown[i] =
            ExAllocateCacheAwareRundownProtection(NonPagedPoolNx, STRATA_POOL_TAG);
        if (vol->WriteRundown[i] == NULL) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    /* Slot 1 starts run-down so the first StrataDrainWritePath() can re-initialize it legally. */
    ExWaitForRundownProtectionReleaseCacheAware(vol->WriteRundown[1]);
    ExRundownCompletedCacheAware(vol->WriteRundown[1]);

    WDF_OBJECT_ATTRIBUTES childAttrs;
    WDF_OBJECT_ATTRIBUTES_INIT(&childAttrs);
    childAttrs.ParentObject = device;
    status = WdfWaitLockCreate(&childAttrs, &vol->StateLock);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_WORKITEM_CONFIG wiCfg;
    WDF_WORKITEM_CONFIG_INIT(&wiCfg, StrataResizeWorkItem);
    wiCfg.AutomaticSerialization = FALSE;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&childAttrs, STRATA_RESIZE_WORKITEM_CTX);
    childAttrs.ParentObject = device;
    status = WdfWorkItemCreate(&wiCfg, &childAttrs, &vol->ResizeWorkItem);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    StrataGetResizeWorkItemCtx(vol->ResizeWorkItem)->VolumeDevice = device;
    return STATUS_SUCCESS;
}

_Use_decl_annotations_ NTSTATUS StrataEvtSelfManagedIoInit(WDFDEVICE Device)
{
    PSTRATA_VOLUME_CTX vol = StrataGetVolumeCtx(Device);
    /* Fail open to passthrough on removable media, geometry errors, or OOM. */
    if (g_Global.PassthroughMode || ReadAcquire(&vol->TrackingActive) != 0 ||
        StrataIsRemovableBus(Device)) {
        return STATUS_SUCCESS;
    }

    UNICODE_STRING pdoName = {0};
    ULONG64 volSize = 0ULL;
    STRATA_BITMAP_STATE *state = NULL;
    if (!NT_SUCCESS(StrataQueryPdoName(Device, &pdoName))) {
        return STATUS_SUCCESS;
    }
    if (!NT_SUCCESS(StrataQueryVolumeLength(Device, &volSize)) ||
        !NT_SUCCESS(StrataAllocBitmapState(volSize, STRATA_VOL_FLAG_RESYNC_REQUIRED, &state))) {
        ExFreePoolWithTag(pdoName.Buffer, STRATA_POOL_TAG);
        return STATUS_SUCCESS;
    }

    vol->PdoName = pdoName;

    WdfWaitLockAcquire(vol->StateLock, NULL);
    WritePointerRelease(&vol->ActiveState, state);
    WriteRelease(&vol->TrackingActive, 1);
    WdfWaitLockRelease(vol->StateLock);

    /* Assign InstanceId under VolumeListLock so VolumeList stays sorted by ascending ID. */
    WdfWaitLockAcquire(g_Global.VolumeListLock, NULL);
    vol->InstanceId = (ULONG64)InterlockedIncrement64(&g_Global.NextInstanceId);
    InsertTailList(&g_Global.VolumeList, &vol->ListEntry);
    g_Global.AttachedVolumeCount++;
    vol->InVolumeList = TRUE;
    WdfWaitLockRelease(g_Global.VolumeListLock);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_ VOID StrataEvtSelfManagedIoCleanup(WDFDEVICE Device)
{
    PSTRATA_VOLUME_CTX vol = StrataGetVolumeCtx(Device);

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

    WdfWaitLockAcquire(vol->StateLock, NULL);
    BOOLEAN wasActive = (ReadAcquire(&vol->TrackingActive) != 0);
    WriteRelease(&vol->TrackingActive, 0);
    STRATA_BITMAP_STATE *oldState = (STRATA_BITMAP_STATE *)ReadPointerAcquire(&vol->ActiveState);
    WritePointerRelease(&vol->ActiveState, NULL);
    if (wasActive && vol->WriteRundown[0] != NULL && vol->WriteRundown[1] != NULL) {
        ULONG slot = (ULONG)ReadAcquire(&vol->ActiveRundownSlot) & 1u;
        ExWaitForRundownProtectionReleaseCacheAware(vol->WriteRundown[slot]);
        ExRundownCompletedCacheAware(vol->WriteRundown[slot]);
    }
    vol->OwnerFile = NULL;
    WriteRelease(&vol->Suppressed, 0);
    WdfWaitLockRelease(vol->StateLock);

    /* Flush outside StateLock because StrataResizeWorkItem acquires StateLock. */
    if (vol->ResizeWorkItem != NULL) {
        WdfWorkItemFlush(vol->ResizeWorkItem);
    }
    if (oldState != NULL) {
        StrataFreeBitmapState(oldState);
    }
}

_Use_decl_annotations_ VOID StrataEvtVolumeCleanup(WDFOBJECT Object)
{
    PSTRATA_VOLUME_CTX vol = StrataGetVolumeCtx(Object);
    STRATA_BITMAP_STATE *state = (STRATA_BITMAP_STATE *)ReadPointerAcquire(&vol->ActiveState);
    if (state != NULL) {
        WritePointerRelease(&vol->ActiveState, NULL);
        StrataFreeBitmapState(state);
    }
    if (vol->PdoName.Buffer != NULL) {
        ExFreePoolWithTag(vol->PdoName.Buffer, STRATA_POOL_TAG);
        RtlZeroMemory(&vol->PdoName, sizeof(vol->PdoName));
    }
    /* WDF invokes EvtCleanupCallback for WDFDEVICE objects at PASSIVE_LEVEL. */
    if (KeGetCurrentIrql() <= APC_LEVEL) {
        for (ULONG i = 0; i < 2u; i++) {
            if (vol->WriteRundown[i] != NULL) {
                ExFreeCacheAwareRundownProtection(vol->WriteRundown[i]);
                vol->WriteRundown[i] = NULL;
            }
        }
    }
}

_Use_decl_annotations_ VOID StrataResizeWorkItem(WDFWORKITEM WorkItem)
{
    PSTRATA_VOLUME_CTX vol = StrataGetVolumeCtx(StrataGetResizeWorkItemCtx(WorkItem)->VolumeDevice);
    InterlockedExchange(&vol->ResizePending, 0);

    ULONG64 newSize = 0ULL;
    if (ReadAcquire(&vol->TrackingActive) == 0 ||
        !NT_SUCCESS(StrataQueryVolumeLength(vol->Device, &newSize))) {
        return;
    }

    WdfWaitLockAcquire(vol->StateLock, NULL);
    STRATA_BITMAP_STATE *cur = (STRATA_BITMAP_STATE *)ReadPointerAcquire(&vol->ActiveState);
    BOOLEAN changed =
        (cur != NULL && ReadAcquire(&vol->TrackingActive) != 0 && cur->VolumeSizeBytes != newSize);
    WdfWaitLockRelease(vol->StateLock);
    if (!changed) {
        return;
    }

    STRATA_BITMAP_STATE *newState = NULL;
    if (!NT_SUCCESS(StrataAllocBitmapState(newSize, STRATA_VOL_FLAG_RESYNC_REQUIRED, &newState))) {
        WdfWaitLockAcquire(vol->StateLock, NULL);
        cur = (STRATA_BITMAP_STATE *)ReadPointerAcquire(&vol->ActiveState);
        if (cur != NULL) {
            StrataCbtMarkResyncRequired(cur);
        }
        WdfWaitLockRelease(vol->StateLock);
        return;
    }

    WdfWaitLockAcquire(vol->StateLock, NULL);
    STRATA_BITMAP_STATE *oldState = (STRATA_BITMAP_STATE *)ReadPointerAcquire(&vol->ActiveState);
    if (oldState == NULL || ReadAcquire(&vol->TrackingActive) == 0 ||
        oldState->VolumeSizeBytes == newSize) {
        WdfWaitLockRelease(vol->StateLock);
        StrataFreeBitmapState(newState);
        return;
    }

    /* Publish newState and drain old writers BEFORE CopyForResize reads oldState. */
    WritePointerRelease(&vol->ActiveState, newState);
    StrataDrainWritePath(vol);
    StrataCbtCopyForResize(newState, oldState);
    if (ReadAcquire(&vol->Suppressed) == 0) {
        vol->OwnerFile = NULL;
    }
    WdfWaitLockRelease(vol->StateLock);
    StrataFreeBitmapState(oldState);
}

_Use_decl_annotations_ NTSTATUS StrataPreprocessWrite(WDFDEVICE Device, PIRP Irp)
{
    PSTRATA_VOLUME_CTX vol = StrataGetVolumeCtx(Device);
    if (!g_Global.PassthroughMode && ReadAcquire(&vol->TrackingActive) != 0) {
        PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
        ULONG len = irpSp->Parameters.Write.Length;
        LONGLONG offset = irpSp->Parameters.Write.ByteOffset.QuadPart;
        ULONG slot = 0u;
        if (len > 0u && offset >= 0 && StrataAcquireWriteRundown(vol, &slot)) {
            STRATA_BITMAP_STATE *state =
                (STRATA_BITMAP_STATE *)ReadPointerAcquire(&vol->ActiveState);
            if (state != NULL && ReadAcquire(&vol->Suppressed) == 0 &&
                StrataCbtMarkRange(state, (STRATA_U64)offset, (STRATA_U64)len)) {
                StrataEnqueueResize(vol);
            }
            ExReleaseRundownProtectionCacheAware(vol->WriteRundown[slot]);
        }
    }
    IoSkipCurrentIrpStackLocation(Irp);
    return WdfDeviceWdmDispatchPreprocessedIrp(Device, Irp);
}

_IRQL_requires_max_(DISPATCH_LEVEL) static VOID
StrataHandleDsmAttributes(_In_ PSTRATA_VOLUME_CTX Vol, _In_ PIRP Irp, _In_ PIO_STACK_LOCATION IrpSp)
{
    ULONG inLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    if (Irp->AssociatedIrp.SystemBuffer == NULL || inLen < sizeof(DEVICE_DSM_INPUT)) {
        return;
    }
    const DEVICE_DSM_INPUT *dsm = (const DEVICE_DSM_INPUT *)Irp->AssociatedIrp.SystemBuffer;
    if (dsm->Action == DeviceDsmAction_None || IsDsmActionNonDestructive(dsm->Action)) {
        return;
    }

    ULONG slot = 0u;
    if (!StrataAcquireWriteRundown(Vol, &slot)) {
        return;
    }
    STRATA_BITMAP_STATE *state = (STRATA_BITMAP_STATE *)ReadPointerAcquire(&Vol->ActiveState);
    if (state != NULL && ReadAcquire(&Vol->Suppressed) == 0) {
        BOOLEAN overflow = FALSE;
        if ((dsm->Flags & DEVICE_DSM_FLAG_ENTIRE_DATA_SET_RANGE) != 0u) {
            overflow = StrataCbtMarkRange(state, 0ULL, state->VolumeSizeBytes);
        } else if (dsm->DataSetRangesLength >= sizeof(DEVICE_DSM_RANGE) &&
                   dsm->DataSetRangesOffset <= inLen &&
                   dsm->DataSetRangesLength <= inLen - dsm->DataSetRangesOffset) {
            const UCHAR *base =
                (const UCHAR *)Irp->AssociatedIrp.SystemBuffer + dsm->DataSetRangesOffset;
            ULONG count = dsm->DataSetRangesLength / (ULONG)sizeof(DEVICE_DSM_RANGE);
            for (ULONG i = 0; i < count; i++) {
                DEVICE_DSM_RANGE range;
                RtlCopyMemory(&range, base + ((SIZE_T)i * sizeof(DEVICE_DSM_RANGE)), sizeof(range));
                if (range.StartingOffset >= 0 && range.LengthInBytes > 0ULL &&
                    StrataCbtMarkRange(state, (STRATA_U64)range.StartingOffset,
                                       range.LengthInBytes)) {
                    overflow = TRUE;
                }
            }
        }
        if (overflow) {
            StrataEnqueueResize(Vol);
        }
    }
    ExReleaseRundownProtectionCacheAware(Vol->WriteRundown[slot]);
}

#ifdef IOCTL_STORAGE_MANAGE_BYPASS_IO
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

    /* METHOD_BUFFERED aliases input and output; snapshot inputs before writing output. */
    const BPIO_INPUT *in = (const BPIO_INPUT *)Irp->AssociatedIrp.SystemBuffer;
    BPIO_OPERATIONS op = in->Operation;
    BPIO_INFLAGS inFlags = in->InFlags;
    if (op == BPIO_OP_DISABLE ||
        ((op == BPIO_OP_ENABLE || op == BPIO_OP_QUERY) && inFlags == BPIO_INFL_NONE)) {
        return FALSE;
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

_Use_decl_annotations_ NTSTATUS StrataPreprocessDeviceControl(WDFDEVICE Device, PIRP Irp)
{
    PSTRATA_VOLUME_CTX vol = StrataGetVolumeCtx(Device);
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    ULONG ioctl = irpSp->Parameters.DeviceIoControl.IoControlCode;

    switch (ioctl) {
    case IOCTL_VOLSNAP_FLUSH_AND_HOLD_WRITES:
        if (!g_Global.PassthroughMode && ReadAcquire(&vol->TrackingActive) != 0) {
            InterlockedIncrement64(&vol->VolsnapFlushSeq);
            ULONG slot = 0u;
            if (StrataAcquireWriteRundown(vol, &slot)) {
                STRATA_BITMAP_STATE *state =
                    (STRATA_BITMAP_STATE *)ReadPointerAcquire(&vol->ActiveState);
                if (state != NULL) {
                    (VOID) StrataCbtOnVolsnapFlush(state);
                }
                ExReleaseRundownProtectionCacheAware(vol->WriteRundown[slot]);
            }
        }
        break;

    case IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES:
        if (!g_Global.PassthroughMode && ReadAcquire(&vol->TrackingActive) != 0) {
            StrataHandleDsmAttributes(vol, Irp, irpSp);
        }
        break;

#ifdef IOCTL_STORAGE_MANAGE_BYPASS_IO
    case IOCTL_STORAGE_MANAGE_BYPASS_IO: {
        NTSTATUS vetoStatus = STATUS_SUCCESS;
        if (StrataTryVetoBypassIo(Irp, irpSp, &vetoStatus)) {
            return vetoStatus;
        }
        break;
    }
#endif

    case IOCTL_DISK_UPDATE_DRIVE_SIZE:
    case IOCTL_VOLUME_ONLINE:
    case IOCTL_VOLUME_POST_ONLINE:
        if (!g_Global.PassthroughMode && ReadAcquire(&vol->TrackingActive) != 0) {
            ULONG slot = 0u;
            if (StrataAcquireWriteRundown(vol, &slot)) {
                StrataEnqueueResize(vol);
                ExReleaseRundownProtectionCacheAware(vol->WriteRundown[slot]);
            }
        }
        break;

    default:
        break;
    }

    IoSkipCurrentIrpStackLocation(Irp);
    return WdfDeviceWdmDispatchPreprocessedIrp(Device, Irp);
}
