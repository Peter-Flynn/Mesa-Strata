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

_IRQL_requires_(PASSIVE_LEVEL) _Requires_lock_held_(Vol->StateLock) static STRATA_U32
StrataComposeVolumeFlagsLocked(_In_ const STRATA_VOLUME_CTX *Vol, _In_ STRATA_U32 BaseFlags)
{
    return BaseFlags | STRATA_VOL_FLAG_TRACKING |
           ((ReadAcquire(&Vol->Suppressed) != 0) ? STRATA_VOL_FLAG_SUPPRESSED : 0u) |
           (Vol->PersistedOnBoot ? STRATA_VOL_FLAG_PERSISTED_BOOT : 0u) |
           (Vol->HasGptPartitionGuid ? STRATA_VOL_FLAG_HAS_GPT_GUID : 0u);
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
    WDF_OBJECT_ATTRIBUTES fileAttr;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&fileAttr, STRATA_CONTROL_FILE_CTX);
    WdfDeviceInitSetFileObjectConfig(devInit, &fileCfg, &fileAttr);
    WdfControlDeviceInitSetShutdownNotification(devInit, StrataEvtControlShutdown,
                                                WdfDeviceLastChanceShutdown);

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

_Use_decl_annotations_ VOID StrataEvtControlShutdown(WDFDEVICE Device)
{
    UNREFERENCED_PARAMETER(Device);
    StrataStoreHandleShutdown();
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
    StrataStoreFillInfo(Out);
}

/* Returns a WdfObjectReference'd volume; caller dereferences after releasing vol->StateLock. */
_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataFindVolumeByName(_In_ STRATA_U32 AbiVersion, _In_ STRATA_U32 NameChars,
                       _In_reads_(STRATA_CBT_MAX_NAME_CHARS) const STRATA_U16 *PdoNameBuf,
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
    /*
     * Publish CleanedUp before walking VolumeList so concurrent parallel IOCTLs observing
     * vol->StateLock (or hot-plugged volumes added after this walk) fail closed.
     */
    PSTRATA_CONTROL_FILE_CTX fileCtx = StrataGetControlFileCtx(FileObject);
    if (fileCtx != NULL) {
        WriteRelease(&fileCtx->CleanedUp, 1);
    }

    /* Walk VolumeList in stack batches via monotonic InstanceId (zero alloc, strict lock order). */
    ULONG64 lastId = 0ULL;
    for (;;) {
        WDFDEVICE batch[32];
        ULONG count = StrataSnapshotVolumeBatch(&lastId, batch, RTL_NUMBER_OF(batch));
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
StrataDispatchVolumeIoctl(_In_ WDFREQUEST Request, _In_ ULONG IoControlCode,
                          _Always_(_Out_) SIZE_T *OutBytes)
{
    *OutBytes = 0u;

    WDFFILEOBJECT reqFile = WdfRequestGetFileObject(Request);
    PSTRATA_CONTROL_FILE_CTX fileCtx = NULL;
    if (IoControlCode != IOCTL_STRATA_QUERY_VOLUME) {
        if (reqFile == NULL) {
            return STATUS_INVALID_HANDLE;
        }
        fileCtx = StrataGetControlFileCtx(reqFile);
        if (fileCtx == NULL) {
            return STATUS_INVALID_HANDLE;
        }
    }

    /* Snapshot all input fields and consume PdoName before any METHOD_BUFFERED output writes. */
    STRATA_U32 abiVersion = 0u;
    STRATA_U32 nameChars = 0u;
    STRATA_U64 expectedInstanceId = 0ULL;
    STRATA_U64 armToken = 0ULL;
    STRATA_U64 epochId = 0ULL;
    STRATA_U64 byteOffset = 0ULL;
    STRATA_U32 ackAction = 0u;
    BOOLEAN requireInstanceId = TRUE;
    const STRATA_U16 *pdoName = NULL;
    SIZE_T minOutBytes = 0u;
    PVOID rawIn = NULL;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;

    switch (IoControlCode) {
    case IOCTL_STRATA_QUERY_VOLUME: {
        status =
            WdfRequestRetrieveInputBuffer(Request, sizeof(STRATA_VOLUME_NAME_IN), &rawIn, NULL);
        if (!NT_SUCCESS(status)) {
            return status;
        }
        const STRATA_VOLUME_NAME_IN *in = (const STRATA_VOLUME_NAME_IN *)rawIn;
        abiVersion = in->AbiVersion;
        nameChars = in->NameChars;
        pdoName = in->PdoName;
        requireInstanceId = FALSE;
        minOutBytes = sizeof(STRATA_VOLUME_INFO_OUT);
        break;
    }

    case IOCTL_STRATA_ARM_SNAPSHOT: {
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(STRATA_ARM_IN), &rawIn, NULL);
        if (!NT_SUCCESS(status)) {
            return status;
        }
        const STRATA_ARM_IN *in = (const STRATA_ARM_IN *)rawIn;
        abiVersion = in->AbiVersion;
        nameChars = in->NameChars;
        expectedInstanceId = in->ExpectedInstanceId;
        pdoName = in->PdoName;
        minOutBytes = sizeof(STRATA_ARM_OUT);
        break;
    }

    case IOCTL_STRATA_FREEZE_EPOCH: {
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(STRATA_FREEZE_IN), &rawIn, NULL);
        if (!NT_SUCCESS(status)) {
            return status;
        }
        const STRATA_FREEZE_IN *in = (const STRATA_FREEZE_IN *)rawIn;
        abiVersion = in->AbiVersion;
        nameChars = in->NameChars;
        expectedInstanceId = in->ExpectedInstanceId;
        armToken = in->ArmToken;
        pdoName = in->PdoName;
        minOutBytes = sizeof(STRATA_FREEZE_OUT);
        break;
    }

    case IOCTL_STRATA_READ_BITMAP: {
        status =
            WdfRequestRetrieveInputBuffer(Request, sizeof(STRATA_READ_BITMAP_IN), &rawIn, NULL);
        if (!NT_SUCCESS(status)) {
            return status;
        }
        const STRATA_READ_BITMAP_IN *in = (const STRATA_READ_BITMAP_IN *)rawIn;
        abiVersion = in->AbiVersion;
        nameChars = in->NameChars;
        expectedInstanceId = in->ExpectedInstanceId;
        epochId = in->EpochId;
        byteOffset = in->ByteOffset;
        pdoName = in->PdoName;
        minOutBytes = 1u;
        break;
    }

    case IOCTL_STRATA_ACK_EPOCH: {
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(STRATA_ACK_IN), &rawIn, NULL);
        if (!NT_SUCCESS(status)) {
            return status;
        }
        const STRATA_ACK_IN *in = (const STRATA_ACK_IN *)rawIn;
        if (in->Reserved0 != 0u) {
            return STATUS_INVALID_PARAMETER;
        }
        abiVersion = in->AbiVersion;
        nameChars = in->NameChars;
        expectedInstanceId = in->ExpectedInstanceId;
        epochId = in->EpochId;
        ackAction = in->Action;
        pdoName = in->PdoName;
        break;
    }

    default:
        return STATUS_INVALID_DEVICE_REQUEST;
    }

    PVOID outBuf = NULL;
    SIZE_T outLen = 0u;
    if (minOutBytes > 0u) {
        status = WdfRequestRetrieveOutputBuffer(Request, minOutBytes, &outBuf, &outLen);
        if (!NT_SUCCESS(status)) {
            return status;
        }
    }

    PSTRATA_VOLUME_CTX vol = NULL;
    status = StrataFindVolumeByName(abiVersion, nameChars, pdoName, expectedInstanceId,
                                    requireInstanceId, &vol);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /*
     * Read-only QUERY_VOLUME skips StrataReconcileVolumeSize (synchronous 5s-timeout
     * IOCTL_DISK_GET_LENGTH_INFO down the storage stack) while ResizePending == 0 so periodic
     * status polls neither wake sleeping disks nor stall 2s status-pipe deadlines; ARM_SNAPSHOT
     * still reconciles unconditionally before arming a backup.
     */
    if ((IoControlCode == IOCTL_STRATA_ARM_SNAPSHOT ||
         (IoControlCode == IOCTL_STRATA_QUERY_VOLUME && ReadAcquire(&vol->ResizePending) != 0)) &&
        ReadAcquire(&g_Global.ShuttingDown) == 0 && ReadPointerAcquire(&vol->ActiveState) != NULL) {
        StrataReconcileVolumeSize(vol);
    }

    union {
        STRATA_VOLUME_INFO_OUT VolumeInfo;
        STRATA_ARM_OUT Arm;
        STRATA_FREEZE_OUT Freeze;
    } reply;
    RtlZeroMemory(&reply, sizeof(reply));
    SIZE_T replyBytes = 0u;

    UCHAR resetCid[16] = {0};
    if (IoControlCode == IOCTL_STRATA_ACK_EPOCH && ackAction == STRATA_ACK_RESET_BASELINE) {
        StrataGenerateRandomId(resetCid);
    }

    StrataLockVolumeState(vol);
    STRATA_BITMAP_STATE *state = (STRATA_BITMAP_STATE *)ReadPointerAcquire(&vol->ActiveState);
    if (fileCtx != NULL && ReadAcquire(&fileCtx->CleanedUp) != 0) {
        status = STATUS_FILE_CLOSED;
    } else if (state == NULL) {
        status = STATUS_DEVICE_REMOVED;
    } else if (IoControlCode != IOCTL_STRATA_QUERY_VOLUME &&
               IoControlCode != IOCTL_STRATA_READ_BITMAP &&
               ReadAcquire(&g_Global.ShuttingDown) != 0) {
        status = STATUS_SHUTDOWN_IN_PROGRESS;
    } else {
        switch (IoControlCode) {
        case IOCTL_STRATA_QUERY_VOLUME:
            reply.VolumeInfo.AbiVersion = STRATA_CBT_ABI_VERSION;
            reply.VolumeInfo.VolumeFlags =
                StrataComposeVolumeFlagsLocked(vol, StrataCbtQueryFlags(state));
            reply.VolumeInfo.BlockSize = STRATA_CBT_BLOCK_SIZE;
            reply.VolumeInfo.InstanceId = vol->InstanceId;
            reply.VolumeInfo.VolumeSizeBytes = state->VolumeSizeBytes;
            reply.VolumeInfo.BlockCount = state->BlockCount;
            reply.VolumeInfo.CurrentEpochId = state->CurrentEpochId;
            reply.VolumeInfo.VolsnapFlushSeq = (STRATA_U64)ReadAcquire64(&vol->VolsnapFlushSeq);
            RtlCopyMemory(reply.VolumeInfo.ContinuityId, vol->ContinuityId,
                          sizeof(reply.VolumeInfo.ContinuityId));
            if (vol->HasGptPartitionGuid) {
                RtlCopyMemory(reply.VolumeInfo.GptPartitionGuid, vol->GptPartitionGuid,
                              sizeof(reply.VolumeInfo.GptPartitionGuid));
            }
            replyBytes = sizeof(reply.VolumeInfo);
            break;

        case IOCTL_STRATA_ARM_SNAPSHOT:
            if (ReadAcquire(&vol->Suppressed) != 0 ||
                (vol->OwnerFile != NULL && vol->OwnerFile != reqFile)) {
                status = STATUS_DEVICE_BUSY;
            } else {
                STRATA_U64 outArmToken = 0ULL;
                STRATA_U64 activeEpochId = 0ULL;
                STRATA_U32 armFlags = 0u;
                if (!StrataCbtBeginArm(state, &outArmToken, &activeEpochId, &armFlags)) {
                    StrataAbortLocked(vol, state);
                    if (!StrataCbtBeginArm(state, &outArmToken, &activeEpochId, &armFlags)) {
                        status = STATUS_INVALID_DEVICE_STATE;
                    }
                }
                if (NT_SUCCESS(status)) {
                    /* Drain pre-arm writers before clearing FlushObserved and returning to VSS. */
                    StrataDrainWritePath(vol);
                    StrataCbtResetFlushObserved(state);
                    vol->OwnerFile = reqFile;

                    reply.Arm.AbiVersion = STRATA_CBT_ABI_VERSION;
                    reply.Arm.VolumeFlags =
                        StrataComposeVolumeFlagsLocked(vol, StrataCbtQueryFlags(state));
                    reply.Arm.ArmToken = outArmToken;
                    reply.Arm.ActiveEpochId = activeEpochId;
                    reply.Arm.VolumeSizeBytes = state->VolumeSizeBytes;
                    reply.Arm.BlockCount = state->BlockCount;
                    replyBytes = sizeof(reply.Arm);
                }
            }
            break;

        case IOCTL_STRATA_FREEZE_EPOCH: {
            STRATA_U64 outEpochId = 0ULL;
            STRATA_U32 epochFlags = 0u;
            if (vol->OwnerFile != reqFile) {
                status = STATUS_ACCESS_DENIED;
            } else if (!StrataCbtFreezeEpoch(state, armToken, &outEpochId, &epochFlags)) {
                status = STATUS_INVALID_DEVICE_STATE;
            } else {
                /* Drain dual-mark writers so the frozen epoch is immutable before reads start. */
                StrataDrainWritePath(vol);
                reply.Freeze.AbiVersion = STRATA_CBT_ABI_VERSION;
                reply.Freeze.EpochFlags =
                    StrataComposeVolumeFlagsLocked(vol, StrataCbtQueryFlags(state));
                reply.Freeze.EpochId = outEpochId;
                reply.Freeze.VolumeSizeBytes = state->VolumeSizeBytes;
                reply.Freeze.BlockCount = state->BlockCount;
                reply.Freeze.BitmapBytes = state->BitmapBytes;
                RtlCopyMemory(reply.Freeze.ContinuityId, vol->ContinuityId,
                              sizeof(reply.Freeze.ContinuityId));
                replyBytes = sizeof(reply.Freeze);
            }
            break;
        }

        case IOCTL_STRATA_READ_BITMAP: {
            STRATA_U64 copied = 0ULL;
            if (vol->OwnerFile != reqFile) {
                status = STATUS_ACCESS_DENIED;
            } else if (StrataCbtGetMode(state) != STRATA_MODE_FROZEN_WAITING_ACK ||
                       epochId == 0ULL || epochId != state->FrozenEpochId) {
                status = STATUS_INVALID_DEVICE_STATE;
            } else if (!StrataCbtReadFrozenChunk(state, epochId, byteOffset, (STRATA_U8 *)outBuf,
                                                 (STRATA_U64)outLen, &copied)) {
                status = STATUS_INVALID_PARAMETER;
            } else {
                *OutBytes = (SIZE_T)copied;
            }
            break;
        }

        case IOCTL_STRATA_ACK_EPOCH:
            switch (ackAction) {
            case STRATA_ACK_COMMIT:
                if (vol->OwnerFile != reqFile) {
                    status = STATUS_ACCESS_DENIED;
                } else if (!StrataCbtAckCommit(state, epochId)) {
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
                } else if (ReadAcquire(&vol->Suppressed) == 0) {
                    status = STATUS_INVALID_DEVICE_STATE;
                } else {
                    if (!StrataCbtResetBaseline(state, 0u)) {
                        StrataCbtMarkResyncRequired(state);
                        status = STATUS_INVALID_DEVICE_STATE;
                    } else {
                        RtlCopyMemory(vol->ContinuityId, resetCid, sizeof(vol->ContinuityId));
                        vol->PersistedOnBoot = FALSE;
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
            break;

        default:
            status = STATUS_INVALID_DEVICE_REQUEST;
            break;
        }
    }
    StrataUnlockVolumeState(vol);
    WdfObjectDereference(vol->Device);

    if (NT_SUCCESS(status) && replyBytes > 0u) {
        if (outBuf == NULL || outLen < replyBytes) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(outBuf, &reply, replyBytes);
            *OutBytes = replyBytes;
        }
    }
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

    if (ReadAcquire(&g_Global.ShuttingDown) != 0 && IoControlCode != IOCTL_STRATA_GET_DRIVER_INFO &&
        IoControlCode != IOCTL_STRATA_QUERY_VOLUME && IoControlCode != IOCTL_STRATA_READ_BITMAP) {
        WdfRequestComplete(Request, STATUS_SHUTDOWN_IN_PROGRESS);
        return;
    }

    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    SIZE_T outBytes = 0u;

    switch (IoControlCode) {
    case IOCTL_STRATA_GET_DRIVER_INFO:
    case IOCTL_STRATA_CHECKIN: {
        STRATA_DRIVER_INFO_OUT *out = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
        if (NT_SUCCESS(status) && IoControlCode == IOCTL_STRATA_CHECKIN) {
            /*
             * Consume on-disk Model 1B slot or durably persist StoreInvalidatedByPassthrough=1
             * BEFORE clearing BootStrikeCount to 0.
             */
            status = StrataStoreOnCheckin();
            if (NT_SUCCESS(status)) {
                status = StrataResetBootStrikes();
            }
        }
        if (NT_SUCCESS(status)) {
            StrataFillDriverInfo(out);
            outBytes = sizeof(*out);
        }
        break;
    }

    case IOCTL_STRATA_STORE_CONTROL: {
        PVOID rawIn = NULL;
        STRATA_DRIVER_INFO_OUT *out = NULL;
        status =
            WdfRequestRetrieveInputBuffer(Request, sizeof(STRATA_STORE_CONTROL_IN), &rawIn, NULL);
        if (NT_SUCCESS(status)) {
            status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
        }
        if (NT_SUCCESS(status)) {
            /* METHOD_BUFFERED aliases input and output; snapshot input before filling output. */
            STRATA_STORE_CONTROL_IN inCopy;
            RtlCopyMemory(&inCopy, rawIn, sizeof(inCopy));
            status = StrataStoreControl(&inCopy);
            if (NT_SUCCESS(status)) {
                StrataFillDriverInfo(out);
                outBytes = sizeof(*out);
            }
        }
        break;
    }

    case IOCTL_STRATA_QUERY_VOLUME:
    case IOCTL_STRATA_ARM_SNAPSHOT:
    case IOCTL_STRATA_FREEZE_EPOCH:
    case IOCTL_STRATA_READ_BITMAP:
    case IOCTL_STRATA_ACK_EPOCH:
        status = StrataDispatchVolumeIoctl(Request, IoControlCode, &outBytes);
        break;

    default:
        break;
    }

    WdfRequestCompleteWithInformation(Request, status, outBytes);
}
