# SPDX-License-Identifier: CC0-1.0
# Shared kernel-driver helpers dot-sourced by Install-StrataDriver.ps1 and Uninstall-StrataDriver.ps1.

if (-not [Environment]::Is64BitProcess) {
    throw "64-bit PowerShell is required to manage strata_drv (32-bit WOW64 process detected). Re-run from 64-bit Windows PowerShell or PowerShell 7."
}

$volumeClassSubKey = 'SYSTEM\CurrentControlSet\Control\Class\{71A27CDD-812A-11D0-BEC7-08002BE2092F}'
$strataServiceSubKey = 'SYSTEM\CurrentControlSet\Services\strata_drv'
$scExe = Join-Path (Join-Path $env:SystemRoot 'System32') 'sc.exe'
$pnputilExe = Join-Path (Join-Path $env:SystemRoot 'System32') 'pnputil.exe'

if (-not ('StrataDriverNative' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class StrataDriverNative {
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
        # Sentinel -1 catches failed native binary launches under Continue where LASTEXITCODE is unchanged.
        $global:LASTEXITCODE = -1
        $out = @(& $Command 2>&1)
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevPref
    }
    if ($null -eq $code -or $code -eq -1) {
        $detail = ($out | Out-String).Trim()
        throw "Native command failed to launch or exited with -1: $detail"
    }
    return [pscustomobject]@{ ExitCode = [int]$code; Lines = $out }
}

function Get-VolumeUpperFilters {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($volumeClassSubKey, $false)
    if ($null -eq $key) {
        throw "Volume class registry key HKLM:\$volumeClassSubKey does not exist."
    }
    try {
        $raw = $key.GetValue('UpperFilters', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($null -eq $raw) {
            return [pscustomobject]@{ Exists = $false; Values = [string[]]@() }
        }
        $vals = [string[]]@($raw | ForEach-Object { [string]$_ } | Where-Object { $_ -ne '' })
        return [pscustomobject]@{ Exists = $true; Values = $vals }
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
        # Always write REG_MULTI_SZ explicitly so single-entry lists (e.g. only volsnap) never downgrade to REG_SZ.
        $key.SetValue('UpperFilters', [string[]]$Values, [Microsoft.Win32.RegistryValueKind]::MultiString)
    } finally {
        $key.Close()
    }
}

function Restore-VolumeUpperFilters {
    param([Parameter(Mandatory = $true)][pscustomobject]$Snapshot)
    if (-not $Snapshot.Exists) {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($volumeClassSubKey, $true)
        if ($null -eq $key) {
            throw "Failed to open HKLM:\$volumeClassSubKey for writing during rollback."
        }
        try {
            $key.DeleteValue('UpperFilters', $false)
        } finally {
            $key.Close()
        }
    } else {
        Set-VolumeUpperFilters -Values ([string[]]$Snapshot.Values)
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
        # Match ASCII ':' and CJK full-width U+FF1A via \uFF1A so BOM-less PowerShell 5.1 stays codepage-safe.
        if ($line -imatch '^\s*[^:\uFF1A]+[:\uFF1A]\s*(oem\d+\.inf)\s*$') {
            $stanzaPublished = $Matches[1].ToLowerInvariant()
        } elseif ($line -imatch '^\s*[^:\uFF1A]+[:\uFF1A]\s*(?:.+[\\/])?strata_drv\.inf\s*$') {
            $stanzaIsStrata = $true
        }
    }

    return ,([string[]]$publishedNames.ToArray())
}

function Test-IsRegistryKeyDeletedError {
    param([Parameter(Mandatory = $true)][System.Exception]$Exception)
    # PowerShell wraps .NET method throws in MethodInvocationException; walk InnerException for
    # ERROR_KEY_DELETED (raw Win32 1018 on .NET Framework 4.x or HRESULT 0x800703FA = -2147023878 on .NET 8+).
    $cur = $Exception
    while ($null -ne $cur) {
        if ($cur -is [System.IO.IOException] -and ($cur.HResult -eq 1018 -or $cur.HResult -eq -2147023878)) {
            return $true
        }
        $cur = $cur.InnerException
    }
    return $false
}

function Disable-StrataBootService {
    $cfgRes = Invoke-NativeCapture -Command { & $scExe config strata_drv start= disabled }
    if ($cfgRes.ExitCode -eq 0) {
        return [pscustomobject]@{
            Outcome = 'Disabled'
            Detail  = 'Disabled boot-start service strata_drv (Start=4; takes effect on reboot).'
        }
    }
    if ($cfgRes.ExitCode -eq 1060) {
        return [pscustomobject]@{
            Outcome = 'Absent'
            Detail  = 'Kernel service strata_drv is not registered.'
        }
    }
    if ($cfgRes.ExitCode -ne 1072) {
        $output = ($cfgRes.Lines | Out-String).Trim()
        throw "sc.exe config strata_drv start= disabled failed ($($cfgRes.ExitCode)): $output"
    }

    # ERROR_SERVICE_MARKED_FOR_DELETE (1072): SCM refuses ChangeServiceConfig when DeleteFlag=1,
    # leaving Start=0 (SERVICE_BOOT_START). winload.efi ignores DeleteFlag and still loads Start=0
    # drivers before SCM starts, so write Start=4 (SERVICE_DISABLED) directly to the service key.
    $keyVanished = $false
    $svcKey = $null
    try {
        $svcKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($strataServiceSubKey, $true)
        if ($null -eq $svcKey) {
            $keyVanished = $true
        } else {
            $svcKey.SetValue('Start', [int]4, [Microsoft.Win32.RegistryValueKind]::DWord)
        }
    } catch {
        if (Test-IsRegistryKeyDeletedError -Exception $_.Exception) {
            $keyVanished = $true
        } else {
            throw
        }
    } finally {
        if ($null -ne $svcKey) {
            $svcKey.Close()
        }
    }

    if (-not $keyVanished) {
        $verifyKey = $null
        try {
            $verifyKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($strataServiceSubKey, $false)
            if ($null -eq $verifyKey) {
                $keyVanished = $true
            } else {
                $verifiedStart = $verifyKey.GetValue('Start', $null)
                if ($null -eq $verifiedStart) {
                    throw "Post-write verification of HKLM:\$strataServiceSubKey\Start failed: value is missing."
                }
                $verifiedKind = $verifyKey.GetValueKind('Start')
                if ($verifiedKind -ne [Microsoft.Win32.RegistryValueKind]::DWord -or -not ($verifiedStart -is [int]) -or $verifiedStart -ne 4) {
                    throw "Post-write verification of HKLM:\$strataServiceSubKey\Start failed: expected DWORD 4 (SERVICE_DISABLED), found kind='$verifiedKind' value='$verifiedStart'."
                }
            }
        } catch {
            if (Test-IsRegistryKeyDeletedError -Exception $_.Exception) {
                $keyVanished = $true
            } else {
                throw
            }
        } finally {
            if ($null -ne $verifyKey) {
                $verifyKey.Close()
            }
        }
    }

    if ($keyVanished) {
        $state = [StrataDriverNative]::QueryServiceState('strata_drv')
        if ($state -ne -1) {
            throw "HKLM:\$strataServiceSubKey vanished while SCM still reports strata_drv present (state=$state); unable to confirm Start=4 (SERVICE_DISABLED)."
        }
        return [pscustomobject]@{
            Outcome = 'Absent'
            Detail  = 'Kernel service strata_drv completed pending deletion and is now absent.'
        }
    }

    return [pscustomobject]@{
        Outcome = 'DisabledPendingDelete'
        Detail  = "Kernel service strata_drv is marked for deletion (ERROR_SERVICE_MARKED_FOR_DELETE); verified HKLM:\$strataServiceSubKey\Start=4 (SERVICE_DISABLED) so winload.efi skips strata_drv.sys on reboot."
    }
}
