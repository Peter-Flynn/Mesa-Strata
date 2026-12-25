# SPDX-License-Identifier: CC0-1.0
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [switch]$Finalize
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$volumeClassSubKey = 'SYSTEM\CurrentControlSet\Control\Class\{71A27CDD-812A-11D0-BEC7-08002BE2092F}'
$scExe = Join-Path (Join-Path $env:SystemRoot 'System32') 'sc.exe'
$pnputilExe = Join-Path (Join-Path $env:SystemRoot 'System32') 'pnputil.exe'

if (-not ('StrataUninstallNative' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class StrataUninstallNative {
    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(string lpMachineName, string lpDatabaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenServiceW(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatus(IntPtr hService, out SERVICE_STATUS lpServiceStatus);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);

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

    // Returns -1 when ERROR_SERVICE_DOES_NOT_EXIST (1060), else SERVICE_STATUS.dwCurrentState (1 = STOPPED, 4 = RUNNING).
    public static int QueryServiceState(string serviceName) {
        IntPtr scm = OpenSCManagerW(null, null, 0x0001u);
        if (scm == IntPtr.Zero) {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        try {
            IntPtr svc = OpenServiceW(scm, serviceName, 0x0004u);
            if (svc == IntPtr.Zero) {
                int err = Marshal.GetLastWin32Error();
                if (err == 1060) {
                    return -1;
                }
                throw new Win32Exception(err);
            }
            try {
                SERVICE_STATUS status;
                if (!QueryServiceStatus(svc, out status)) {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }
                return unchecked((int)status.dwCurrentState);
            } finally {
                CloseServiceHandle(svc);
            }
        } finally {
            CloseServiceHandle(scm);
        }
    }
}
'@
}

function Invoke-NativeCapture {
    param([Parameter(Mandatory = $true)][scriptblock]$Command)
    $prevPref = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $global:LASTEXITCODE = 0
        $out = @(& $Command 2>&1)
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevPref
    }
    return [pscustomobject]@{ ExitCode = $code; Lines = $out }
}

function Get-VolumeUpperFilters {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($volumeClassSubKey, $false)
    if ($null -eq $key) {
        throw "Volume class registry key HKLM:\$volumeClassSubKey does not exist."
    }
    try {
        $raw = $key.GetValue('UpperFilters', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($null -eq $raw) {
            return [string[]]@()
        }
        return [string[]]@($raw | ForEach-Object { [string]$_ } | Where-Object { $_ -ne '' })
    } finally {
        $key.Close()
    }
}

function Set-VolumeUpperFilters {
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Values)
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($volumeClassSubKey, $true)
    if ($null -eq $key) {
        throw "Failed to open HKLM:\$volumeClassSubKey for writing."
    }
    try {
        # Always write REG_MULTI_SZ explicitly so single-entry lists (e.g. only volsnap) stay MultiString.
        $key.SetValue('UpperFilters', [string[]]$Values, [Microsoft.Win32.RegistryValueKind]::MultiString)
    } finally {
        $key.Close()
    }
}

function Test-ListContains {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Items,
        [Parameter(Mandatory = $true)][string]$Needle
    )
    foreach ($item in $Items) {
        if ($item.Equals($Needle, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

function Get-StrataKernelServiceState {
    $state = [StrataUninstallNative]::QueryServiceState('strata_drv')
    switch ($state) {
        -1 { return 'NotFound' }
        1  { return 'Stopped' }
        4  { return 'Running' }
        default { return "Active($state)" }
    }
}

function Get-StrataDriverPackages {
    $enumRes = Invoke-NativeCapture -Command { & $pnputilExe /enum-drivers }
    if ($enumRes.ExitCode -ne 0) {
        throw "pnputil /enum-drivers failed with exit code $($enumRes.ExitCode): $($enumRes.Lines | Out-String)"
    }

    $publishedNames = New-Object System.Collections.Generic.List[string]
    $stanzaPublished = $null
    $stanzaIsStrata = $false

    # Trailing blank sentinel flushes the final stanza at EOF without duplicating flush logic.
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($rawLine in $enumRes.Lines) {
        $lines.Add([string]$rawLine)
    }
    $lines.Add('')

    foreach ($line in $lines) {
        if ([string]::IsNullOrWhiteSpace($line)) {
            if ($stanzaIsStrata -and $null -ne $stanzaPublished -and -not $publishedNames.Contains($stanzaPublished)) {
                $publishedNames.Add($stanzaPublished)
            }
            $stanzaPublished = $null
            $stanzaIsStrata = $false
            continue
        }
        if ($line -imatch '^\s*[^:]+:\s*(oem\d+\.inf)\s*$') {
            $stanzaPublished = $Matches[1].ToLowerInvariant()
        } elseif ($line -imatch '^\s*[^:]+:\s*(?:.+[\\/])?strata_drv\.inf\s*$') {
            $stanzaIsStrata = $true
        }
    }

    return [string[]]$publishedNames.ToArray()
}

if (-not $Finalize) {
    # Phase 1: strip strata_drv from Volume\UpperFilters first, verify volsnap remains, then
    # disable boot-start loading so winload.efi skips strata_drv.sys on the next boot without
    # risking INACCESSIBLE_BOOT_DEVICE. Never stop or delete the service prior to reboot.
    $before = [string[]]@(Get-VolumeUpperFilters)
    Write-Host "Phase 1 — Pre-removal Volume UpperFilters: $($before -join ', ')"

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

    $after = [string[]]@(Get-VolumeUpperFilters)
    if ((Test-ListContains -Items $after -Needle 'strata_drv') -or -not (Test-ListContains -Items $after -Needle 'volsnap')) {
        [Console]::Error.WriteLine("Post-write Volume UpperFilters verification failed: $($after -join ', ').")
        exit 1
    }

    # Run unconditionally after UpperFilters verification (even when $removedCount -eq 0) so a
    # StartType=0 boot-start driver does not reload on reboot and deadlock -Finalize.
    $cfgRes = Invoke-NativeCapture -Command { & $scExe config strata_drv start= disabled }
    if ($cfgRes.ExitCode -eq 0) {
        Write-Host "Disabled boot-start service strata_drv (takes effect on reboot)."
    } elseif ($cfgRes.ExitCode -eq 1060) {
        Write-Host "Kernel service strata_drv is not registered."
    } else {
        [Console]::Error.WriteLine("sc.exe config strata_drv start= disabled failed ($($cfgRes.ExitCode)): $($cfgRes.Lines | Out-String)")
        exit 1
    }

    Write-Host "Phase 1 complete — Volume UpperFilters: $($after -join ', ')"
    Write-Host "Refusing to stop or delete strata_drv service or driver store package prior to reboot."
    Write-Host "Next steps: reboot Windows, then run Uninstall-StrataDriver.ps1 -Finalize (exit 3010)."
    exit 3010
}

# Phase 2 (-Finalize): run strictly post-reboot after strata_drv is absent from UpperFilters and unloaded.
$filters = [string[]]@(Get-VolumeUpperFilters)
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

if ($svcState -ne 'NotFound') {
    $delRes = Invoke-NativeCapture -Command { & $scExe delete strata_drv }
    if ($delRes.ExitCode -ne 0 -and $delRes.ExitCode -ne 1060) {
        [Console]::Error.WriteLine("sc.exe delete strata_drv failed ($($delRes.ExitCode)): $($delRes.Lines | Out-String)")
        exit 1
    }
    Write-Host "Deleted kernel service strata_drv."
} else {
    Write-Host "Kernel service strata_drv is already absent."
}

try {
    $publishedNames = [string[]]@(Get-StrataDriverPackages)
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}

foreach ($oemInf in $publishedNames) {
    Write-Host "Removing staged driver package $oemInf (strata_drv.inf)..."
    $rmRes = Invoke-NativeCapture -Command { & $pnputilExe /delete-driver $oemInf }
    if ($rmRes.ExitCode -ne 0 -and $rmRes.ExitCode -ne 3010) {
        [Console]::Error.WriteLine("pnputil /delete-driver $oemInf failed with exit code $($rmRes.ExitCode): $($rmRes.Lines | Out-String)")
        exit 1
    }
}

Write-Host "Phase 2 complete — strata_drv service removed and $($publishedNames.Count) driver package(s) deleted."
exit 0
