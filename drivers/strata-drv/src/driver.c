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

_IRQL_requires_(PASSIVE_LEVEL) static VOID
StrataGenerateBootId(_Out_writes_bytes_all_(16) PUCHAR BootId)
{
    RtlZeroMemory(BootId, 16u);
    if (!NT_SUCCESS(BCryptGenRandom(NULL, BootId, 16u, BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
        LARGE_INTEGER sysTime = {0};
        LARGE_INTEGER perfFreq = {0};
        LARGE_INTEGER perfCount = KeQueryPerformanceCounter(&perfFreq);
        ULONG64 qpcStamp = 0ULL;
        ULONG64 interruptTime = KeQueryInterruptTimePrecise(&qpcStamp);
        KeQuerySystemTimePrecise(&sysTime);

        ULONG64 words[2];
        words[0] = StrataMix64((ULONG64)sysTime.QuadPart ^ (ULONG64)perfCount.QuadPart ^
                               (ULONG64)(ULONG_PTR)&g_Global);
        words[1] = StrataMix64(interruptTime ^ qpcStamp ^ (ULONG64)perfFreq.QuadPart ^ words[0]);
        RtlCopyMemory(BootId, words, sizeof(words));
    }

    UCHAR acc = 0u;
    for (ULONG i = 0; i < 16u; i++) {
        acc |= BootId[i];
    }
    if (acc == 0u) {
        BootId[0] = 1u;
    }
}

_IRQL_requires_(PASSIVE_LEVEL) static VOID StrataReadBootParams(_In_ WDFDRIVER Driver)
{
    DECLARE_CONST_UNICODE_STRING(valDisable, L"DisableTracking");
    DECLARE_CONST_UNICODE_STRING(valStrikes, L"BootStrikeCount");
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
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valStrikes, &strikeVal))) {
        InterlockedExchange(&g_Global.BootStrikeCount,
                            (strikeVal > (ULONG)MAXLONG) ? MAXLONG : (LONG)strikeVal);
        if (strikeVal >= STRATA_MAX_BOOT_STRIKES) {
            g_Global.StrikeTripped = TRUE;
        }
    }

    WdfRegistryClose(key);
    g_Global.PassthroughMode = (BOOLEAN)(g_Global.DisabledByReg || g_Global.StrikeTripped);
}

_Must_inspect_result_ _IRQL_requires_(PASSIVE_LEVEL) static NTSTATUS
StrataWriteBootStrikeCount(_In_ ULONG NewCount)
{
    DECLARE_CONST_UNICODE_STRING(valStrikes, L"BootStrikeCount");
    WDFKEY key = NULL;
    NTSTATUS status = WdfDriverOpenParametersRegistryKey(g_Global.Driver, KEY_SET_VALUE,
                                                         WDF_NO_OBJECT_ATTRIBUTES, &key);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = WdfRegistryAssignULong(key, &valStrikes, NewCount);
    WdfRegistryClose(key);
    return status;
}

_Use_decl_annotations_ VOID StrataBootReinit(PDRIVER_OBJECT DriverObject, PVOID Context,
                                             ULONG Count)
{
    UNREFERENCED_PARAMETER(DriverObject);
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Count);

    if (g_Global.PassthroughMode) {
        return;
    }

    WdfWaitLockAcquire(g_Global.BootGuardLock, NULL);
    if (ReadAcquire(&g_Global.CheckedIn) == 0) {
        LONG cur = ReadAcquire(&g_Global.BootStrikeCount);
        LONG next = (cur < (LONG)STRATA_MAX_BOOT_STRIKES) ? (cur + 1) : cur;
        if (next > 0) {
            InterlockedExchange(&g_Global.BootStrikeCount, next);
            (VOID) StrataWriteBootStrikeCount((ULONG)next);
        }
    }
    WdfWaitLockRelease(g_Global.BootGuardLock);
}

_Use_decl_annotations_ NTSTATUS StrataResetBootStrikes(VOID)
{
    WdfWaitLockAcquire(g_Global.BootGuardLock, NULL);
    NTSTATUS status = StrataWriteBootStrikeCount(0u);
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

    StrataGenerateBootId(g_Global.BootId);
    StrataReadBootParams(driver);

    status = StrataCreateControlDevice(driver);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* Increment BootStrikeCount only after boot filesystems and writable hives mount. */
    if (!g_Global.PassthroughMode) {
        IoRegisterBootDriverReinitialization(DriverObject, StrataBootReinit, NULL);
    }
    return STATUS_SUCCESS;
}
