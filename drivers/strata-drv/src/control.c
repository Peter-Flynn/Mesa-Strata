/* SPDX-License-Identifier: CC0-1.0 */

#include "driver.h"

_IRQL_requires_(PASSIVE_LEVEL) _Requires_lock_held_(Vol->StateLock) static VOID
StrataAbortLocked(_Inout_ PSTRATA_VOLUME_CTX Vol, _Inout_ STRATA_BITMAP_STATE *State)
{
    STRATA_BOOL needsDrain = STRATA_FALSE;
    StrataCbtAbortMerge(State, &needsDrain);
    if (needsDrain) {
        StrataDrainWritePath(Vol);
        StrataCbtClearStandby(State);
    }
}

_Use_decl_annotations_ NTSTATUS StrataCreateControlDevice(WDFDRIVER Driver)
{
    DECLARE_CONST_UNICODE_STRING(ntName, STRATA_CBT_DEVICE_NAME);
    DECLARE_CONST_UNICODE_STRING(dosName, STRATA_CBT_DOS_NAME);

    PWDFDEVICE_INIT devInit = WdfControlDeviceInitAllocate(Driver, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL);
    if (devInit == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    WDFDEVICE controlDevice = NULL;
    WdfDeviceInitSetExclusive(devInit, FALSE);
    WdfDeviceInitSetDeviceType(devInit, FILE_DEVICE_STRATA_CBT);
    WdfDeviceInitSetIoType(devInit, WdfDeviceIoBuffered);

    NTSTATUS status = WdfDeviceInitAssignName(devInit, &ntName);
    if (!NT_SUCCESS(status)) {
        goto Cleanup;
    }

    WDF_FILEOBJECT_CONFIG fileCfg;
    WDF_FILEOBJECT_CONFIG_INIT(&fileCfg, WDF_NO_EVENT_CALLBACK, WDF_NO_EVENT_CALLBACK,
                               StrataEvtControlFileCleanup);
    fileCfg.AutoForwardCleanupClose = WdfFalse;
    WdfDeviceInitSetFileObjectConfig(devInit, &fileCfg, WDF_NO_OBJECT_ATTRIBUTES);

    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ExecutionLevel = WdfExecutionLevelPassive;
    status = WdfDeviceCreate(&devInit, &attrs, &controlDevice);
    if (!NT_SUCCESS(status)) {
        goto Cleanup;
    }

    status = WdfDeviceCreateSymbolicLink(controlDevice, &dosName);
    if (!NT_SUCCESS(status)) {
        goto Cleanup;
    }

    WDF_IO_QUEUE_CONFIG queueCfg;
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queueCfg, WdfIoQueueDispatchParallel);
    queueCfg.PowerManaged = WdfFalse;
    queueCfg.EvtIoDeviceControl = StrataEvtControlIoDeviceControl;

    WDFQUEUE queue = NULL;
    status = WdfIoQueueCreate(controlDevice, &queueCfg, &attrs, &queue);
    if (!NT_SUCCESS(status)) {
        goto Cleanup;
    }

    WdfControlFinishInitializing(controlDevice);
    g_Global.ControlDevice = controlDevice;
    return STATUS_SUCCESS;

Cleanup:
    if (devInit != NULL) {
        WdfDeviceInitFree(devInit);
    }
    if (controlDevice != NULL) {
        WdfObjectDelete(controlDevice);
    }
    return status;
}

_IRQL_requires_(PASSIVE_LEVEL) static VOID StrataFillDriverInfo(_Out_ STRATA_DRIVER_INFO_OUT *Out)
{
    RtlZeroMemory(Out, sizeof(*Out));
    Out->AbiVersion = STRATA_CBT_ABI_VERSION;
    Out->DriverFlags = (g_Global.PassthroughMode ? STRATA_DRV_FLAG_PASSTHROUGH : 0u) |
                       (g_Global.DisabledByReg ? STRATA_DRV_FLAG_DISABLED_REG : 0u) |
                       (g_Global.StrikeTripped ? STRATA_DRV_FLAG_STRIKE_TRIPPED : 0u);
    LONG strikes = ReadAcquire(&g_Global.BootStrikeCount);
    Out->BootStrikeCount = (strikes > 0) ? (STRATA_U32)strikes : 0u;

    WdfWaitLockAcquire(g_Global.VolumeListLock, NULL);
    Out->AttachedVolumeCount = g_Global.AttachedVolumeCount;
    WdfWaitLockRelease(g_Global.VolumeListLock);

    RtlCopyMemory(Out->BootId, g_Global.BootId, sizeof(Out->BootId));
}

/* Returns a WdfObjectReference'd volume; caller dereferences after releasing vol->StateLock. */
_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataFindVolumeByName(_In_ STRATA_U32 AbiVersion, _In_ STRATA_U32 NameChars,
                       _In_reads_(STRATA_CBT_MAX_NAME_CHARS) STRATA_U16 *PdoNameBuf,
                       _In_ STRATA_U64 ExpectedInstanceId, _In_ BOOLEAN RequireInstanceId,
                       _Outptr_ PSTRATA_VOLUME_CTX *OutVol)
{
    *OutVol = NULL;
    if (AbiVersion != STRATA_CBT_ABI_VERSION) {
        return STATUS_REVISION_MISMATCH;
    }
    if (NameChars == 0u || NameChars >= STRATA_CBT_MAX_NAME_CHARS || PdoNameBuf[NameChars] != 0u ||
        (RequireInstanceId && ExpectedInstanceId == 0ULL)) {
        return STATUS_INVALID_PARAMETER;
    }
    for (STRATA_U32 i = 0; i < NameChars; i++) {
        if (PdoNameBuf[i] == 0u) {
            return STATUS_INVALID_PARAMETER;
        }
    }

    UNICODE_STRING needle;
    needle.Length = (USHORT)(NameChars * sizeof(WCHAR));
    needle.MaximumLength = (USHORT)((NameChars + 1u) * sizeof(WCHAR));
    needle.Buffer = (PWCH)PdoNameBuf;
    NTSTATUS status = STATUS_OBJECT_NAME_NOT_FOUND;

    WdfWaitLockAcquire(g_Global.VolumeListLock, NULL);
    for (PLIST_ENTRY e = g_Global.VolumeList.Flink; e != &g_Global.VolumeList; e = e->Flink) {
        PSTRATA_VOLUME_CTX v = CONTAINING_RECORD(e, STRATA_VOLUME_CTX, ListEntry);
        if (RtlEqualUnicodeString(&v->PdoName, &needle, TRUE)) {
            if (RequireInstanceId && v->InstanceId != ExpectedInstanceId) {
                status = STATUS_DEVICE_REMOVED;
            } else {
                WdfObjectReference(v->Device);
                *OutVol = v;
                status = STATUS_SUCCESS;
            }
            break;
        }
    }
    WdfWaitLockRelease(g_Global.VolumeListLock);
    return status;
}

_Use_decl_annotations_ VOID StrataEvtControlFileCleanup(WDFFILEOBJECT FileObject)
{
    /* Walk VolumeList in stack batches via monotonic InstanceId (zero alloc, strict lock order). */
    ULONG64 lastId = 0ULL;
    for (;;) {
        WDFDEVICE batch[32];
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

        for (ULONG i = 0; i < count; i++) {
            PSTRATA_VOLUME_CTX vol = StrataGetVolumeCtx(batch[i]);
            StrataLockVolumeState(vol);
            if (vol->OwnerFile == FileObject) {
                STRATA_BITMAP_STATE *state =
                    (STRATA_BITMAP_STATE *)ReadPointerAcquire(&vol->ActiveState);
                vol->OwnerFile = NULL;
                if (ReadAcquire(&vol->Suppressed) != 0) {
                    if (state != NULL) {
                        StrataCbtMarkResyncRequired(state);
                    }
                    WriteRelease(&vol->Suppressed, 0);
                }
                if (state != NULL) {
                    StrataAbortLocked(vol, state);
                }
            }
            StrataUnlockVolumeState(vol);
            WdfObjectDereference(batch[i]);
        }
    }
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataHandleQueryVolume(_In_ WDFREQUEST Request, _Out_ PULONG_PTR OutBytes)
{
    *OutBytes = 0u;
    STRATA_VOLUME_NAME_IN *in = NULL;
    STRATA_VOLUME_INFO_OUT *out = NULL;
    NTSTATUS status = WdfRequestRetrieveInputBuffer(Request, sizeof(*in), (PVOID *)&in, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    PSTRATA_VOLUME_CTX vol = NULL;
    status = StrataFindVolumeByName(in->AbiVersion, in->NameChars, in->PdoName, 0ULL, FALSE, &vol);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (ReadAcquire(&vol->TrackingActive) != 0) {
        StrataReconcileVolumeSize(vol);
    }

    StrataLockVolumeState(vol);
    const STRATA_BITMAP_STATE *state =
        (const STRATA_BITMAP_STATE *)ReadPointerAcquire(&vol->ActiveState);
    if (state == NULL || ReadAcquire(&vol->TrackingActive) == 0) {
        status = STATUS_DEVICE_REMOVED;
    } else {
        RtlZeroMemory(out, sizeof(*out));
        out->AbiVersion = STRATA_CBT_ABI_VERSION;
        out->VolumeFlags = StrataCbtQueryFlags(state) | STRATA_VOL_FLAG_TRACKING |
                           ((ReadAcquire(&vol->Suppressed) != 0) ? STRATA_VOL_FLAG_SUPPRESSED : 0u);
        out->BlockSize = STRATA_CBT_BLOCK_SIZE;
        out->InstanceId = vol->InstanceId;
        out->VolumeSizeBytes = state->VolumeSizeBytes;
        out->BlockCount = state->BlockCount;
        out->CurrentEpochId = state->CurrentEpochId;
        out->VolsnapFlushSeq = (STRATA_U64)ReadAcquire64(&vol->VolsnapFlushSeq);
        *OutBytes = sizeof(*out);
    }
    StrataUnlockVolumeState(vol);
    WdfObjectDereference(vol->Device);
    return status;
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataHandleArmSnapshot(_In_ WDFREQUEST Request, _Out_ PULONG_PTR OutBytes)
{
    *OutBytes = 0u;
    WDFFILEOBJECT reqFile = WdfRequestGetFileObject(Request);
    if (reqFile == NULL) {
        return STATUS_INVALID_HANDLE;
    }

    STRATA_ARM_IN *in = NULL;
    STRATA_ARM_OUT *out = NULL;
    NTSTATUS status = WdfRequestRetrieveInputBuffer(Request, sizeof(*in), (PVOID *)&in, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    PSTRATA_VOLUME_CTX vol = NULL;
    status = StrataFindVolumeByName(in->AbiVersion, in->NameChars, in->PdoName,
                                    in->ExpectedInstanceId, TRUE, &vol);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (ReadAcquire(&vol->TrackingActive) != 0) {
        StrataReconcileVolumeSize(vol);
    }

    StrataLockVolumeState(vol);
    STRATA_BITMAP_STATE *state = (STRATA_BITMAP_STATE *)ReadPointerAcquire(&vol->ActiveState);
    if (state == NULL || ReadAcquire(&vol->TrackingActive) == 0) {
        status = STATUS_DEVICE_REMOVED;
    } else if (ReadAcquire(&vol->Suppressed) != 0 ||
               (vol->OwnerFile != NULL && vol->OwnerFile != reqFile)) {
        status = STATUS_DEVICE_BUSY;
    } else {
        STRATA_U64 armToken = 0ULL;
        STRATA_U64 activeEpochId = 0ULL;
        STRATA_U32 armFlags = 0u;
        if (!StrataCbtBeginArm(state, &armToken, &activeEpochId, &armFlags)) {
            StrataAbortLocked(vol, state);
            if (!StrataCbtBeginArm(state, &armToken, &activeEpochId, &armFlags)) {
                status = STATUS_INVALID_DEVICE_STATE;
            }
        }
        if (NT_SUCCESS(status)) {
            /* Drain pre-arm writers before clearing FlushObserved and returning to VSS. */
            StrataDrainWritePath(vol);
            StrataCbtResetFlushObserved(state);
            vol->OwnerFile = reqFile;

            RtlZeroMemory(out, sizeof(*out));
            out->AbiVersion = STRATA_CBT_ABI_VERSION;
            out->VolumeFlags = StrataCbtQueryFlags(state) | STRATA_VOL_FLAG_TRACKING;
            out->ArmToken = armToken;
            out->ActiveEpochId = activeEpochId;
            out->VolumeSizeBytes = state->VolumeSizeBytes;
            out->BlockCount = state->BlockCount;
            *OutBytes = sizeof(*out);
        }
    }
    StrataUnlockVolumeState(vol);
    WdfObjectDereference(vol->Device);
    return status;
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataHandleFreezeEpoch(_In_ WDFREQUEST Request, _Out_ PULONG_PTR OutBytes)
{
    *OutBytes = 0u;
    WDFFILEOBJECT reqFile = WdfRequestGetFileObject(Request);
    if (reqFile == NULL) {
        return STATUS_INVALID_HANDLE;
    }

    STRATA_FREEZE_IN *in = NULL;
    STRATA_FREEZE_OUT *out = NULL;
    NTSTATUS status = WdfRequestRetrieveInputBuffer(Request, sizeof(*in), (PVOID *)&in, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    PSTRATA_VOLUME_CTX vol = NULL;
    status = StrataFindVolumeByName(in->AbiVersion, in->NameChars, in->PdoName,
                                    in->ExpectedInstanceId, TRUE, &vol);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    StrataLockVolumeState(vol);
    STRATA_BITMAP_STATE *state = (STRATA_BITMAP_STATE *)ReadPointerAcquire(&vol->ActiveState);
    STRATA_U64 epochId = 0ULL;
    STRATA_U32 epochFlags = 0u;
    if (state == NULL || ReadAcquire(&vol->TrackingActive) == 0) {
        status = STATUS_DEVICE_REMOVED;
    } else if (vol->OwnerFile != reqFile) {
        status = STATUS_ACCESS_DENIED;
    } else if (!StrataCbtFreezeEpoch(state, in->ArmToken, &epochId, &epochFlags)) {
        status = STATUS_INVALID_DEVICE_STATE;
    } else {
        /* Drain dual-mark writers so the frozen epoch is immutable before reads start. */
        StrataDrainWritePath(vol);
        RtlZeroMemory(out, sizeof(*out));
        out->AbiVersion = STRATA_CBT_ABI_VERSION;
        out->EpochFlags = epochFlags | STRATA_VOL_FLAG_TRACKING;
        out->EpochId = epochId;
        out->VolumeSizeBytes = state->VolumeSizeBytes;
        out->BlockCount = state->BlockCount;
        out->BitmapBytes = state->BitmapBytes;
        *OutBytes = sizeof(*out);
    }
    StrataUnlockVolumeState(vol);
    WdfObjectDereference(vol->Device);
    return status;
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataHandleReadBitmap(_In_ WDFREQUEST Request, _Out_ PULONG_PTR OutBytes)
{
    *OutBytes = 0u;
    WDFFILEOBJECT reqFile = WdfRequestGetFileObject(Request);
    if (reqFile == NULL) {
        return STATUS_INVALID_HANDLE;
    }

    STRATA_READ_BITMAP_IN *in = NULL;
    PVOID outBuf = NULL;
    SIZE_T outLen = 0u;
    NTSTATUS status = WdfRequestRetrieveInputBuffer(Request, sizeof(*in), (PVOID *)&in, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = WdfRequestRetrieveOutputBuffer(Request, 1u, &outBuf, &outLen);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    PSTRATA_VOLUME_CTX vol = NULL;
    status = StrataFindVolumeByName(in->AbiVersion, in->NameChars, in->PdoName,
                                    in->ExpectedInstanceId, TRUE, &vol);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    StrataLockVolumeState(vol);
    const STRATA_BITMAP_STATE *state =
        (const STRATA_BITMAP_STATE *)ReadPointerAcquire(&vol->ActiveState);
    STRATA_U64 copied = 0ULL;
    if (state == NULL || ReadAcquire(&vol->TrackingActive) == 0) {
        status = STATUS_DEVICE_REMOVED;
    } else if (vol->OwnerFile != reqFile) {
        status = STATUS_ACCESS_DENIED;
    } else if (StrataCbtGetMode(state) != STRATA_MODE_FROZEN_WAITING_ACK || in->EpochId == 0ULL ||
               in->EpochId != state->FrozenEpochId) {
        status = STATUS_INVALID_DEVICE_STATE;
    } else if (!StrataCbtReadFrozenChunk(state, in->EpochId, in->ByteOffset, (STRATA_U8 *)outBuf,
                                         (STRATA_U64)outLen, &copied)) {
        status = STATUS_INVALID_PARAMETER;
    } else {
        *OutBytes = (ULONG_PTR)copied;
    }
    StrataUnlockVolumeState(vol);
    WdfObjectDereference(vol->Device);
    return status;
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataHandleAckEpoch(_In_ WDFREQUEST Request)
{
    WDFFILEOBJECT reqFile = WdfRequestGetFileObject(Request);
    if (reqFile == NULL) {
        return STATUS_INVALID_HANDLE;
    }

    STRATA_ACK_IN *in = NULL;
    NTSTATUS status = WdfRequestRetrieveInputBuffer(Request, sizeof(*in), (PVOID *)&in, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    if (in->Reserved0 != 0u) {
        return STATUS_INVALID_PARAMETER;
    }

    PSTRATA_VOLUME_CTX vol = NULL;
    status = StrataFindVolumeByName(in->AbiVersion, in->NameChars, in->PdoName,
                                    in->ExpectedInstanceId, TRUE, &vol);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    StrataLockVolumeState(vol);
    STRATA_BITMAP_STATE *state = (STRATA_BITMAP_STATE *)ReadPointerAcquire(&vol->ActiveState);
    if (state == NULL || ReadAcquire(&vol->TrackingActive) == 0) {
        status = STATUS_DEVICE_REMOVED;
    } else {
        switch (in->Action) {
        case STRATA_ACK_COMMIT:
            if (vol->OwnerFile != reqFile) {
                status = STATUS_ACCESS_DENIED;
            } else if (!StrataCbtAckCommit(state, in->EpochId)) {
                status = STATUS_INVALID_DEVICE_STATE;
            } else {
                vol->OwnerFile = NULL;
            }
            break;

        case STRATA_ACK_ABORT_MERGE:
            if (vol->OwnerFile != NULL && vol->OwnerFile != reqFile) {
                status = STATUS_ACCESS_DENIED;
            } else {
                StrataAbortLocked(vol, state);
                if (ReadAcquire(&vol->Suppressed) == 0) {
                    vol->OwnerFile = NULL;
                }
            }
            break;

        case STRATA_ACK_SUPPRESS_START:
            if (vol->OwnerFile != NULL && vol->OwnerFile != reqFile) {
                status = STATUS_DEVICE_BUSY;
            } else {
                STRATA_BOOL needsDrain = STRATA_FALSE;
                StrataCbtAbortMerge(state, &needsDrain);
                vol->OwnerFile = reqFile;
                WriteRelease(&vol->Suppressed, 1);
                /* Drains both unsuppressed writers and any prior DUAL_MARK writers. */
                StrataDrainWritePath(vol);
                if (needsDrain) {
                    StrataCbtClearStandby(state);
                }
            }
            break;

        case STRATA_ACK_RESET_BASELINE:
            if (vol->OwnerFile != reqFile) {
                status = STATUS_ACCESS_DENIED;
            } else {
                STRATA_BOOL needsDrain = STRATA_FALSE;
                StrataCbtAbortMerge(state, &needsDrain);
                if (ReadAcquire(&vol->Suppressed) == 0 || needsDrain) {
                    WriteRelease(&vol->Suppressed, 1);
                    StrataDrainWritePath(vol);
                }
                if (!StrataCbtResetBaseline(state, 0u)) {
                    StrataCbtMarkResyncRequired(state);
                    status = STATUS_INVALID_DEVICE_STATE;
                }
                vol->OwnerFile = NULL;
                /* Release publishes zeroed epochs before re-enabling write tracking. */
                WriteRelease(&vol->Suppressed, 0);
            }
            break;

        default:
            status = STATUS_INVALID_PARAMETER;
            break;
        }
    }
    StrataUnlockVolumeState(vol);
    WdfObjectDereference(vol->Device);
    return status;
}

_Use_decl_annotations_ VOID StrataEvtControlIoDeviceControl(WDFQUEUE Queue, WDFREQUEST Request,
                                                            size_t OutputBufferLength,
                                                            size_t InputBufferLength,
                                                            ULONG IoControlCode)
{
    UNREFERENCED_PARAMETER(Queue);
    UNREFERENCED_PARAMETER(OutputBufferLength);
    UNREFERENCED_PARAMETER(InputBufferLength);

    /* Queue uses WdfExecutionLevelPassive; guard runtime & static IRQL analysis. */
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        WdfRequestComplete(Request, STATUS_INVALID_DEVICE_STATE);
        return;
    }

    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR outBytes = 0u;

    switch (IoControlCode) {
    case IOCTL_STRATA_GET_DRIVER_INFO:
    case IOCTL_STRATA_CHECKIN: {
        STRATA_DRIVER_INFO_OUT *out = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
        if (NT_SUCCESS(status) && IoControlCode == IOCTL_STRATA_CHECKIN) {
            status = StrataResetBootStrikes();
        }
        if (NT_SUCCESS(status)) {
            StrataFillDriverInfo(out);
            outBytes = sizeof(*out);
        }
        break;
    }

    case IOCTL_STRATA_QUERY_VOLUME:
        status = StrataHandleQueryVolume(Request, &outBytes);
        break;

    case IOCTL_STRATA_ARM_SNAPSHOT:
        status = StrataHandleArmSnapshot(Request, &outBytes);
        break;

    case IOCTL_STRATA_FREEZE_EPOCH:
        status = StrataHandleFreezeEpoch(Request, &outBytes);
        break;

    case IOCTL_STRATA_READ_BITMAP:
        status = StrataHandleReadBitmap(Request, &outBytes);
        break;

    case IOCTL_STRATA_ACK_EPOCH:
        status = StrataHandleAckEpoch(Request);
        break;

    default:
        break;
    }

    WdfRequestCompleteWithInformation(Request, status, outBytes);
}
