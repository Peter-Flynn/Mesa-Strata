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

if (-not ('StrataCbtDeviceProbe' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class StrataCbtDeviceProbe {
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
    public static bool IsPresent() {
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
    # PowerShell Get-Service omits kernel drivers; sc.exe query reports locale-independent numeric states.
    $res = Invoke-NativeCapture -Command { & $scExe query strata_drv }
    if ($res.ExitCode -eq 1060) {
        return 'NotFound'
    }
    $text = ($res.Lines | Out-String)
    if ($res.ExitCode -ne 0) {
        throw "sc.exe query strata_drv failed ($($res.ExitCode)): $text"
    }
    if ($text -match 'STATE\s*:\s*(\d+)') {
        switch ([int]$Matches[1]) {
            1 { return 'Stopped' }
            4 { return 'Running' }
            default { return "Active($($Matches[1]))" }
        }
    }
    throw "Unable to parse sc.exe query strata_drv state:`n$text"
}

if (-not $Finalize) {
    # Phase 1: strip strata_drv from Volume\UpperFilters only. Never delete the boot-start service
    # or driver store package prior to reboot, or the next boot can hit INACCESSIBLE_BOOT_DEVICE.
    $before = @(Get-VolumeUpperFilters)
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

    $after = @(Get-VolumeUpperFilters)
    if ((Test-ListContains -Items $after -Needle 'strata_drv') -or -not (Test-ListContains -Items $after -Needle 'volsnap')) {
        [Console]::Error.WriteLine("Post-write Volume UpperFilters verification failed: $($after -join ', ').")
        exit 1
    }

    Write-Host "Phase 1 complete — Volume UpperFilters: $($after -join ', ')"
    Write-Host "Refusing to delete strata_drv service or driver store package prior to reboot."
    Write-Host "Next steps: reboot Windows, then run Uninstall-StrataDriver.ps1 -Finalize (exit 3010)."
    exit 3010
}

# Phase 2 (-Finalize): run strictly post-reboot after strata_drv is absent from UpperFilters and unloaded.
$filters = @(Get-VolumeUpperFilters)
if (Test-ListContains -Items $filters -Needle 'strata_drv') {
    [Console]::Error.WriteLine("Cannot finalize: strata_drv is still present in Volume UpperFilters ($($filters -join ', ')). Run Phase 1 without -Finalize and reboot first.")
    exit 1
}

$svcState = Get-StrataKernelServiceState
if ($svcState -ne 'NotFound' -and $svcState -ne 'Stopped') {
    [Console]::Error.WriteLine("Cannot finalize: strata_drv kernel service is still active (state=$svcState). Reboot Windows before running -Finalize.")
    exit 1
}

if ([StrataCbtDeviceProbe]::IsPresent()) {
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

$enumRes = Invoke-NativeCapture -Command { & $pnputilExe /enum-drivers }
if ($enumRes.ExitCode -ne 0) {
    [Console]::Error.WriteLine("pnputil /enum-drivers failed with exit code $($enumRes.ExitCode): $($enumRes.Lines | Out-String)")
    exit 1
}

$publishedNames = New-Object System.Collections.Generic.List[string]
$currentPublished = $null
foreach ($rawLine in $enumRes.Lines) {
    $line = [string]$rawLine
    if ([string]::IsNullOrWhiteSpace($line)) {
        $currentPublished = $null
        continue
    }
    if ($line -imatch '^\s*Published Name\s*:\s*(oem\d+\.inf)\s*$') {
        $currentPublished = $Matches[1].ToLowerInvariant()
        continue
    }
    if ($line -imatch '^\s*Original Name\s*:\s*strata_drv\.inf\s*$' -and $null -ne $currentPublished) {
        if (-not $publishedNames.Contains($currentPublished)) {
            $publishedNames.Add($currentPublished)
        }
        $currentPublished = $null
    }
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
