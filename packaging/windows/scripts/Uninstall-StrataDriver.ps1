# SPDX-License-Identifier: CC0-1.0
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [switch]$Finalize
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$commonScript = Join-Path $PSScriptRoot 'StrataDriverCommon.ps1'
if (-not (Test-Path -LiteralPath $commonScript -PathType Leaf)) {
    [Console]::Error.WriteLine("Required shared script missing: '$commonScript'.")
    exit 1
}
. $commonScript

if (-not ('StrataUninstallNative' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class StrataUninstallNative {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    // Fails closed: returns false only on ERROR_FILE_NOT_FOUND (2) or ERROR_PATH_NOT_FOUND (3).
    public static bool IsCbtDevicePresent() {
        using (var h = CreateFileW(@"\\.\MesaStrataCbt", 0u, 3u, IntPtr.Zero, 3u, 0u, IntPtr.Zero)) {
            if (!h.IsInvalid) {
                return true;
            }
            int err = Marshal.GetLastWin32Error();
            return !(err == 2 || err == 3);
        }
    }
}
'@
}

function Get-StrataKernelServiceState {
    $state = [StrataDriverNative]::QueryServiceState('strata_drv')
    switch ($state) {
        -1 { return 'NotFound' }
        1  { return 'Stopped' }
        4  { return 'Running' }
        default { return "Active($state)" }
    }
}

if (-not $Finalize) {
    # Phase 1: strip strata_drv from Volume\UpperFilters first, verify volsnap remains, then
    # disable boot-start loading so winload.efi skips strata_drv.sys on the next boot without
    # risking INACCESSIBLE_BOOT_DEVICE. Never stop or delete the service prior to reboot.
    $before = [string[]]@((Get-VolumeUpperFilters).Values)
    Write-Host "Phase 1 - Pre-removal Volume UpperFilters: $($before -join ', ')"

    $remaining = New-Object System.Collections.Generic.List[string]
    $removedCount = 0
    foreach ($entry in $before) {
        if ($entry.Equals('strata_drv', [System.StringComparison]::OrdinalIgnoreCase)) {
            $removedCount++
        } else {
            $remaining.Add($entry)
        }
    }

    $remainingArray = [string[]]$remaining.ToArray()
    if (-not (Test-ListContains -Items $remainingArray -Needle 'volsnap')) {
        [Console]::Error.WriteLine("Refusing to write Volume UpperFilters without volsnap (current: $($before -join ', ')).")
        exit 1
    }

    if ($removedCount -gt 0) {
        Set-VolumeUpperFilters -Values $remainingArray
    }

    $after = [string[]]@((Get-VolumeUpperFilters).Values)
    if ((Test-ListContains -Items $after -Needle 'strata_drv') -or -not (Test-ListContains -Items $after -Needle 'volsnap')) {
        [Console]::Error.WriteLine("Post-write Volume UpperFilters verification failed: $($after -join ', ').")
        exit 1
    }

    # Run unconditionally after UpperFilters verification (even when $removedCount -eq 0) so a
    # StartType=0 boot-start driver does not reload on reboot and deadlock -Finalize.
    try {
        $cfgRes = Invoke-NativeCapture -Command { & $scExe config strata_drv start= disabled }
    } catch {
        [Console]::Error.WriteLine("sc.exe config strata_drv start= disabled failed to execute: $($_.Exception.Message)")
        exit 1
    }
    if ($cfgRes.ExitCode -eq 0) {
        Write-Host "Disabled boot-start service strata_drv (takes effect on reboot)."
    } elseif ($cfgRes.ExitCode -eq 1060) {
        Write-Host "Kernel service strata_drv is not registered."
    } elseif ($cfgRes.ExitCode -eq 1072) {
        Write-Host "Kernel service strata_drv is already marked for deletion on reboot (ERROR_SERVICE_MARKED_FOR_DELETE)."
    } else {
        [Console]::Error.WriteLine("sc.exe config strata_drv start= disabled failed ($($cfgRes.ExitCode)): $($cfgRes.Lines | Out-String)")
        exit 1
    }

    Write-Host "Phase 1 complete - Volume UpperFilters: $($after -join ', ')"
    Write-Host "Refusing to stop or delete strata_drv service or driver store package prior to reboot."
    Write-Host "Next steps: reboot Windows, then run Uninstall-StrataDriver.ps1 -Finalize (exit 3010)."
    exit 3010
}

# Phase 2 (-Finalize): run strictly post-reboot after strata_drv is absent from UpperFilters and unloaded.
$filters = [string[]]@((Get-VolumeUpperFilters).Values)
if (Test-ListContains -Items $filters -Needle 'strata_drv') {
    [Console]::Error.WriteLine("Cannot finalize: strata_drv is still present in Volume UpperFilters ($($filters -join ', ')). Run Phase 1 without -Finalize and reboot first.")
    exit 1
}

try {
    $svcState = Get-StrataKernelServiceState
} catch {
    [Console]::Error.WriteLine("Failed to query strata_drv service state: $($_.Exception.Message)")
    exit 1
}
if ($svcState -ne 'NotFound' -and $svcState -ne 'Stopped') {
    [Console]::Error.WriteLine("Cannot finalize: strata_drv kernel service is still active (state=$svcState). Reboot Windows before running -Finalize.")
    exit 1
}

if ([StrataUninstallNative]::IsCbtDevicePresent()) {
    [Console]::Error.WriteLine("Cannot finalize: \\.\MesaStrataCbt control device is still loaded. Reboot Windows before running -Finalize.")
    exit 1
}

$attemptedDelete = $false
if ($svcState -ne 'NotFound') {
    try {
        $delRes = Invoke-NativeCapture -Command { & $scExe delete strata_drv }
    } catch {
        [Console]::Error.WriteLine("sc.exe delete strata_drv failed to execute: $($_.Exception.Message)")
        exit 1
    }
    if ($delRes.ExitCode -ne 0 -and $delRes.ExitCode -ne 1060 -and $delRes.ExitCode -ne 1072) {
        [Console]::Error.WriteLine("sc.exe delete strata_drv failed ($($delRes.ExitCode)): $($delRes.Lines | Out-String)")
        exit 1
    }
    if ($delRes.ExitCode -eq 1060) {
        Write-Host "Kernel service strata_drv is already absent."
    } else {
        if ($delRes.ExitCode -eq 1072) {
            Write-Host "Kernel service strata_drv is already marked for deletion (ERROR_SERVICE_MARKED_FOR_DELETE); verifying removal."
        }
        $attemptedDelete = $true
    }
} else {
    Write-Host "Kernel service strata_drv is already absent."
}

# sc.exe delete returns 0 or 1072 even when an external process holds an open SC_HANDLE
# leaving DeleteFlag=1; confirm SCM reports NotFound before touching DIRID 13 Driver Store files.
try {
    $postDelState = Get-StrataKernelServiceState
} catch {
    [Console]::Error.WriteLine("Failed to verify strata_drv service removal before deleting Driver Store packages: $($_.Exception.Message)")
    exit 1
}
if ($postDelState -ne 'NotFound') {
    [Console]::Error.WriteLine("Cannot finalize: strata_drv service is still registered (state=$postDelState; likely pending DeleteFlag=1 due to an open SCM handle). Refusing to modify the Driver Store; close open SCM handles (or reboot Windows) and re-run Uninstall-StrataDriver.ps1 -Finalize.")
    exit 1
}
if ($attemptedDelete) {
    Write-Host "Deleted kernel service strata_drv."
}

try {
    $publishedNames = Get-StrataDriverPackages
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}

foreach ($oemInf in $publishedNames) {
    Write-Host "Removing staged driver package $oemInf (strata_drv.inf)..."
    try {
        $rmRes = Invoke-NativeCapture -Command { & $pnputilExe /delete-driver $oemInf }
    } catch {
        [Console]::Error.WriteLine("pnputil /delete-driver $oemInf failed to execute: $($_.Exception.Message)")
        exit 1
    }
    if ($rmRes.ExitCode -ne 0 -and $rmRes.ExitCode -ne 3010) {
        [Console]::Error.WriteLine("pnputil /delete-driver $oemInf failed with exit code $($rmRes.ExitCode): $($rmRes.Lines | Out-String)")
        exit 1
    }
}

Write-Host "Phase 2 complete - strata_drv service removed and $($publishedNames.Count) driver package(s) deleted."
exit 0
