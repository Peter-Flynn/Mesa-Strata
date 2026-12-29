/* SPDX-License-Identifier: CC0-1.0 */

#include "driver.h"

STRATA_GLOBAL_CTX g_Global;

_IRQL_requires_max_(HIGH_LEVEL) static ULONG64 StrataMix64(_In_ ULONG64 Value)
{
    Value += 0x9E3779B97F4A7C15ULL;
    Value = (Value ^ (Value >> 30)) * 0xBF58476D1CE4E5B9ULL;
    Value = (Value ^ (Value >> 27)) * 0x94D049BB133111EBULL;
    return Value ^ (Value >> 31);
}

_Use_decl_annotations_ VOID StrataGenerateRandomId(PUCHAR OutId)
{
    RtlZeroMemory(OutId, 16u);
    if (!NT_SUCCESS(BCryptGenRandom(NULL, OutId, 16u, BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
        LARGE_INTEGER sysTime = {0};
        LARGE_INTEGER perfFreq = {0};
        LARGE_INTEGER perfCount = KeQueryPerformanceCounter(&perfFreq);
        ULONG64 qpcStamp = 0ULL;
        ULONG64 interruptTime = KeQueryInterruptTimePrecise(&qpcStamp);
        KeQuerySystemTimePrecise(&sysTime);

        ULONG64 words[2];
        words[0] = StrataMix64((ULONG64)sysTime.QuadPart ^ (ULONG64)perfCount.QuadPart ^
                               (ULONG64)(ULONG_PTR)OutId ^ (ULONG64)(ULONG_PTR)&g_Global);
        words[1] = StrataMix64(interruptTime ^ qpcStamp ^ (ULONG64)perfFreq.QuadPart ^ words[0]);
        RtlCopyMemory(OutId, words, sizeof(words));
    }

    if (StrataStoreGuidIsZero(OutId)) {
        OutId[0] = 1u;
    }
}

_IRQL_requires_(PASSIVE_LEVEL) static VOID StrataReadBootParams(_In_ WDFDRIVER Driver)
{
    DECLARE_CONST_UNICODE_STRING(valDisable, L"DisableTracking");
    DECLARE_CONST_UNICODE_STRING(valStrikes, L"BootStrikeCount");
    DECLARE_CONST_UNICODE_STRING(valStoreGuid, L"StorePartitionGuid");
    DECLARE_CONST_UNICODE_STRING(valStoreInv, L"StoreInvalidatedByPassthrough");
    WDFKEY key = NULL;

    /* At StartType=0 (boot-start), the SYSTEM hive is mounted read-only. */
    if (!NT_SUCCESS(
            WdfDriverOpenParametersRegistryKey(Driver, KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &key))) {
        return;
    }

    ULONG disableVal = 0u;
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valDisable, &disableVal)) && disableVal != 0u) {
        g_Global.DisabledByReg = TRUE;
    }

    ULONG strikeVal = 0u;
    ULONG queriedStrikes = 0u;
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valStrikes, &queriedStrikes))) {
        strikeVal = queriedStrikes;
        InterlockedExchange(&g_Global.BootStrikeCount,
                            (strikeVal > (ULONG)MAXLONG) ? MAXLONG : (LONG)strikeVal);
        if (strikeVal >= STRATA_MAX_BOOT_STRIKES) {
            g_Global.StrikeTripped = TRUE;
        }
    }

    UCHAR guidBuf[16] = {0};
    ULONG guidLen = 0u;
    ULONG guidType = 0u;
    if (NT_SUCCESS(WdfRegistryQueryValue(key, &valStoreGuid, sizeof(guidBuf), guidBuf, &guidLen,
                                         &guidType)) &&
        guidType == REG_BINARY && guidLen == sizeof(guidBuf) && !StrataStoreGuidIsZero(guidBuf)) {
        RtlCopyMemory(g_Global.StorePartitionGuid, guidBuf, sizeof(guidBuf));
        g_Global.StoreConfigured = TRUE;
    }

    ULONG invVal = 0u;
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valStoreInv, &invVal)) && invVal != 0u) {
        g_Global.StoreInvalidatedByPassthrough = TRUE;
    }

    /*
     * A nonzero BootStrikeCount means the prior boot never reached IOCTL_STRATA_CHECKIN (e.g.
     * Safe Mode or early crash), so any unconsumed Model 1B slot on disk may be stale.
     */
    if (g_Global.StoreConfigured && strikeVal > 0u && !g_Global.StoreInvalidatedByPassthrough) {
        g_Global.StoreInvalidatedByPassthrough = TRUE;
        WriteRelease(&g_Global.StoreInvalidatedRegDirty, 1);
    }

    WdfRegistryClose(key);
    g_Global.PassthroughMode = (BOOLEAN)(g_Global.DisabledByReg || g_Global.StrikeTripped);
}

/*
 * Synchronously flushes the SYSTEM hive via ZwFlushKey once Configuration Manager leaves boot-time
 * read-only mode (after smss.exe calls NtInitializeRegistry); before NtInitializeRegistry
 * (CmpNoWrite == TRUE), CmFlushKey returns STATUS_SUCCESS and NtInitializeRegistry flushes dirty
 * boot cells via CmpDoFlushAll(TRUE) before Win32 services start.
 */
_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataFlushRegistryKey(_In_ WDFKEY Key)
{
    HANDLE rawHandle = WdfRegistryWdmGetHandle(Key);
    if (rawHandle == NULL) {
        return STATUS_INVALID_HANDLE;
    }
    return ZwFlushKey(rawHandle);
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataWriteParamUlong(_In_ PCUNICODE_STRING ValueName, _In_ ULONG Value)
{
    WDFKEY key = NULL;
    NTSTATUS status = WdfDriverOpenParametersRegistryKey(g_Global.Driver, KEY_SET_VALUE,
                                                         WDF_NO_OBJECT_ATTRIBUTES, &key);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = WdfRegistryAssignULong(key, ValueName, Value);
    if (NT_SUCCESS(status)) {
        status = StrataFlushRegistryKey(key);
    }
    WdfRegistryClose(key);
    return status;
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataWriteBootStrikeCount(_In_ ULONG NewCount)
{
    DECLARE_CONST_UNICODE_STRING(valStrikes, L"BootStrikeCount");
    return StrataWriteParamUlong(&valStrikes, NewCount);
}

_Use_decl_annotations_ NTSTATUS StrataWriteStoreInvalidatedFlag(ULONG Value)
{
    DECLARE_CONST_UNICODE_STRING(valStoreInv, L"StoreInvalidatedByPassthrough");
    return StrataWriteParamUlong(&valStoreInv, Value);
}

_Use_decl_annotations_ NTSTATUS StrataWriteStorePartitionGuid(const UCHAR Guid[16],
                                                              ULONG InvalidatedFlag)
{
    DECLARE_CONST_UNICODE_STRING(valStoreGuid, L"StorePartitionGuid");
    DECLARE_CONST_UNICODE_STRING(valStoreInv, L"StoreInvalidatedByPassthrough");
    UCHAR guidCopy[16];
    RtlCopyMemory(guidCopy, Guid, sizeof(guidCopy));

    WDFKEY key = NULL;
    NTSTATUS status = WdfDriverOpenParametersRegistryKey(g_Global.Driver, KEY_SET_VALUE,
                                                         WDF_NO_OBJECT_ATTRIBUTES, &key);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    /* When setting InvalidatedFlag=1 (passthrough), persist invalidation before the GUID. */
    if (InvalidatedFlag != 0u) {
        status = WdfRegistryAssignULong(key, &valStoreInv, InvalidatedFlag);
        if (NT_SUCCESS(status)) {
            status =
                WdfRegistryAssignValue(key, &valStoreGuid, REG_BINARY, sizeof(guidCopy), guidCopy);
            /* Always flush valStoreInv=1 even if writing the GUID failed (fail-closed). */
            NTSTATUS flushStatus = StrataFlushRegistryKey(key);
            if (!NT_SUCCESS(flushStatus) && NT_SUCCESS(status)) {
                status = flushStatus;
            }
        }
    } else {
        status = WdfRegistryAssignValue(key, &valStoreGuid, REG_BINARY, sizeof(guidCopy), guidCopy);
        if (NT_SUCCESS(status)) {
            status = WdfRegistryAssignULong(key, &valStoreInv, 0u);
        }
        if (NT_SUCCESS(status)) {
            status = StrataFlushRegistryKey(key);
        }
    }
    WdfRegistryClose(key);
    return status;
}

_Use_decl_annotations_ NTSTATUS StrataDeleteStoreParams(VOID)
{
    DECLARE_CONST_UNICODE_STRING(valStoreGuid, L"StorePartitionGuid");
    DECLARE_CONST_UNICODE_STRING(valStoreInv, L"StoreInvalidatedByPassthrough");
    WDFKEY key = NULL;
    NTSTATUS status = WdfDriverOpenParametersRegistryKey(g_Global.Driver, KEY_SET_VALUE,
                                                         WDF_NO_OBJECT_ATTRIBUTES, &key);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    NTSTATUS st1 = WdfRegistryRemoveValue(key, &valStoreGuid);
    if (st1 == STATUS_OBJECT_NAME_NOT_FOUND) {
        st1 = STATUS_SUCCESS;
    }
    /* Never strip StoreInvalidatedByPassthrough while StorePartitionGuid remains persisted. */
    NTSTATUS st2 = STATUS_SUCCESS;
    if (NT_SUCCESS(st1)) {
        st2 = WdfRegistryRemoveValue(key, &valStoreInv);
        if (st2 == STATUS_OBJECT_NAME_NOT_FOUND) {
            st2 = STATUS_SUCCESS;
        }
        /* Flush StorePartitionGuid removal even if removing StoreInvalidatedByPassthrough fails. */
        NTSTATUS flushStatus = StrataFlushRegistryKey(key);
        if (!NT_SUCCESS(flushStatus) && NT_SUCCESS(st2)) {
            st2 = flushStatus;
        }
    }
    WdfRegistryClose(key);
    return NT_SUCCESS(st1) ? st2 : st1;
}

_Use_decl_annotations_ VOID StrataBootReinit(PDRIVER_OBJECT DriverObject, PVOID Context,
                                             ULONG Count)
{
    UNREFERENCED_PARAMETER(DriverObject);
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Count);

    if (g_Global.PassthroughMode) {
        /*
         * Record passthrough invalidation strictly in registry under StoreLock (zero raw disk I/O);
         * the next tracking boot invalidates both A/B slot headers before clearing this flag.
         */
        NTSTATUS syncSt = StrataStoreSyncInvalidatedRegistry();
        if (!NT_SUCCESS(syncSt)) {
            WriteRelease(&g_Global.StoreInvalidatedRegDirty, 1);
        }
        return;
    }

    WdfWaitLockAcquire(g_Global.BootGuardLock, NULL);
    if (ReadAcquire(&g_Global.CheckedIn) == 0) {
        LONG cur = ReadAcquire(&g_Global.BootStrikeCount);
        LONG next = (cur < (LONG)STRATA_MAX_BOOT_STRIKES) ? (cur + 1) : cur;
        if (next > 0 && NT_SUCCESS(StrataWriteBootStrikeCount((ULONG)next))) {
            InterlockedExchange(&g_Global.BootStrikeCount, next);
        }
    }
    WdfWaitLockRelease(g_Global.BootGuardLock);

    /* Never nest StoreLock inside BootGuardLock. */
    NTSTATUS syncSt = StrataStoreSyncInvalidatedRegistry();
    if (!NT_SUCCESS(syncSt)) {
        WriteRelease(&g_Global.StoreInvalidatedRegDirty, 1);
    }
}

_Use_decl_annotations_ NTSTATUS StrataResetBootStrikes(VOID)
{
    /*
     * Sync StoreInvalidatedByPassthrough BEFORE clearing BootStrikeCount to 0 (StoreLock
     * released before BootGuardLock; never nested).
     */
    NTSTATUS status = StrataStoreSyncInvalidatedRegistry();
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WdfWaitLockAcquire(g_Global.BootGuardLock, NULL);
    status = StrataWriteBootStrikeCount(0u);
    if (NT_SUCCESS(status)) {
        InterlockedExchange(&g_Global.BootStrikeCount, 0);
        WriteRelease(&g_Global.CheckedIn, 1);
    }
    WdfWaitLockRelease(g_Global.BootGuardLock);
    return status;
}

_Use_decl_annotations_ VOID StrataEvtDriverUnload(WDFDRIVER Driver)
{
    UNREFERENCED_PARAMETER(Driver);
    StrataStoreUnload();
}

_Use_decl_annotations_ NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject,
                                            PUNICODE_STRING RegistryPath)
{
    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);
    RtlZeroMemory(&g_Global, sizeof(g_Global));
    InitializeListHead(&g_Global.VolumeList);

    WDF_DRIVER_CONFIG config;
    WDF_DRIVER_CONFIG_INIT(&config, StrataEvtDeviceAdd);
    config.EvtDriverUnload = StrataEvtDriverUnload;
    config.DriverPoolTag = STRATA_POOL_TAG;

    WDFDRIVER driver = NULL;
    NTSTATUS status =
        WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &config, &driver);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    g_Global.Driver = driver;

    WDF_OBJECT_ATTRIBUTES lockAttrs;
    WDF_OBJECT_ATTRIBUTES_INIT(&lockAttrs);
    lockAttrs.ParentObject = driver;
    status = WdfWaitLockCreate(&lockAttrs, &g_Global.BootGuardLock);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = WdfWaitLockCreate(&lockAttrs, &g_Global.VolumeListLock);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    StrataGenerateRandomId(g_Global.BootId);
    StrataReadBootParams(driver);

    status = StrataCreateControlDevice(driver);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* Fail open to Model 1A if store initialization cannot allocate resources at boot. */
    StrataStoreInit(DriverObject, g_Global.ControlDevice);
    /* Expose the control device only after g_Store is initialized. */
    WdfControlFinishInitializing(g_Global.ControlDevice);

    /*
     * Register boot reinit once writable hives mount: tracking boots increment BootStrikeCount,
     * while passthrough boots with a configured store record StoreInvalidatedByPassthrough = 1.
     */
    if (!g_Global.PassthroughMode || g_Global.StoreConfigured) {
        IoRegisterBootDriverReinitialization(DriverObject, StrataBootReinit, NULL);
    }
    return STATUS_SUCCESS;
}
