# SPDX-License-Identifier: CC0-1.0
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$DriverDir,

    [switch]$AllowTestSigned
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$volumeClassSubKey = 'SYSTEM\CurrentControlSet\Control\Class\{71A27CDD-812A-11D0-BEC7-08002BE2092F}'
$scExe = Join-Path (Join-Path $env:SystemRoot 'System32') 'sc.exe'
$pnputilExe = Join-Path (Join-Path $env:SystemRoot 'System32') 'pnputil.exe'

if (-not ('StrataInstallNative' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class StrataInstallNative {
    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEM_CODEINTEGRITY_INFORMATION {
        public uint Length;
        public uint CodeIntegrityOptions;
    }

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

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(
        int SystemInformationClass,
        ref SYSTEM_CODEINTEGRITY_INFORMATION SystemInformation,
        uint SystemInformationLength,
        out uint ReturnLength);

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

    // SystemCodeIntegrityInformation (0x67) / CODEINTEGRITY_OPTION_TESTSIGN (0x02).
    public static bool IsTestSigningEnabled() {
        SYSTEM_CODEINTEGRITY_INFORMATION info = new SYSTEM_CODEINTEGRITY_INFORMATION();
        info.Length = (uint)Marshal.SizeOf(typeof(SYSTEM_CODEINTEGRITY_INFORMATION));
        uint returnLength;
        int status = NtQuerySystemInformation(0x67, ref info, info.Length, out returnLength);
        if (status != 0) {
            throw new InvalidOperationException(
                string.Format("NtQuerySystemInformation(0x67) failed with NTSTATUS 0x{0:X8}.", unchecked((uint)status)));
        }
        return (info.CodeIntegrityOptions & 0x02u) != 0u;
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
            return [pscustomobject]@{ Exists = $false; Values = [string[]]@() }
        }
        $vals = [string[]]@($raw | ForEach-Object { [string]$_ } | Where-Object { $_ -ne '' })
        return [pscustomobject]@{ Exists = $true; Values = $vals }
    } finally {
        $key.Close()
    }
}

function Restore-VolumeUpperFilters {
    param([Parameter(Mandatory = $true)][pscustomobject]$Snapshot)
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($volumeClassSubKey, $true)
    if ($null -eq $key) {
        throw "Failed to open HKLM:\$volumeClassSubKey for writing during rollback."
    }
    try {
        if (-not $Snapshot.Exists) {
            $key.DeleteValue('UpperFilters', $false)
        } else {
            # Always write REG_MULTI_SZ explicitly so single-entry lists never downgrade to REG_SZ.
            $key.SetValue('UpperFilters', [string[]]$Snapshot.Values, [Microsoft.Win32.RegistryValueKind]::MultiString)
        }
    } finally {
        $key.Close()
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

function Assert-TestSignedCertificate {
    param(
        [Parameter(Mandatory = $true)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert,
        [Parameter(Mandatory = $true)][string]$FilePath
    )
    $nowUtc = [DateTime]::UtcNow
    if ($nowUtc -lt $Cert.NotBefore.ToUniversalTime() -or $nowUtc -gt $Cert.NotAfter.ToUniversalTime()) {
        throw "Signer certificate for '$FilePath' is outside its validity window ($($Cert.NotBefore.ToString('u')) .. $($Cert.NotAfter.ToString('u')))."
    }

    $hasCodeSigningEku = $false
    foreach ($ext in $Cert.Extensions) {
        if ($ext -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
            foreach ($oid in $ext.EnhancedKeyUsages) {
                if ($oid.Value -eq '1.3.6.1.5.5.7.3.3') {
                    $hasCodeSigningEku = $true
                    break
                }
            }
        }
        if ($hasCodeSigningEku) {
            break
        }
    }
    if (-not $hasCodeSigningEku) {
        throw "Signer certificate for '$FilePath' lacks the Code Signing EKU (1.3.6.1.5.5.7.3.3)."
    }

    $allowedMask = (
        [int][System.Security.Cryptography.X509Certificates.X509ChainStatusFlags]::UntrustedRoot -bor
        [int][System.Security.Cryptography.X509Certificates.X509ChainStatusFlags]::PartialChain -bor
        [int][System.Security.Cryptography.X509Certificates.X509ChainStatusFlags]::RevocationStatusUnknown -bor
        [int][System.Security.Cryptography.X509Certificates.X509ChainStatusFlags]::OfflineRevocation
    )

    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain -ArgumentList $true
    try {
        [void]$chain.ChainPolicy.ApplicationPolicy.Add((New-Object System.Security.Cryptography.Oid -ArgumentList '1.3.6.1.5.5.7.3.3'))
        $built = $chain.Build($Cert)

        $chainStatuses = @($chain.ChainStatus)
        $disallowedNames = New-Object System.Collections.Generic.List[string]
        foreach ($cs in $chainStatuses) {
            $badBits = ([int]$cs.Status) -band (-bnot $allowedMask)
            if ($badBits -ne 0) {
                $name = ([System.Security.Cryptography.X509Certificates.X509ChainStatusFlags]$badBits).ToString()
                if (-not $disallowedNames.Contains($name)) {
                    $disallowedNames.Add($name)
                }
            }
        }
        if ($disallowedNames.Count -gt 0) {
            throw "Signer certificate chain rejected for '$FilePath' (disallowed ChainStatus: $($disallowedNames -join ', '))."
        }
        # Waive Authenticode UnknownError only when X509Chain.Build actually failed with allowed
        # trust/revocation chain flags; a clean chain build or empty ChainStatus means a non-chain failure.
        if ($built -or $chainStatuses.Count -eq 0) {
            throw "Non-chain Authenticode signature failure for '$FilePath' under UnknownError (ChainBuilt=$built, ChainStatusCount=$($chainStatuses.Count))."
        }
    } finally {
        $chain.Reset()
        if ($chain -is [System.IDisposable]) {
            $chain.Dispose()
        }
    }
}

function Assert-AuthenticodeSigned {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [switch]$AllowTestSignedCert
    )
    $sig = Get-AuthenticodeSignature -LiteralPath $FilePath
    if ($null -eq $sig) {
        throw "Failed to read Authenticode signature for '$FilePath'."
    }

    $status = [string]$sig.Status
    if ($AllowTestSignedCert) {
        if ($null -eq $sig.SignerCertificate) {
            throw "Signature rejected for '$FilePath' (Status=$status, missing SignerCertificate): $($sig.StatusMessage)"
        }
        if ($status -eq 'UnknownError') {
            Assert-TestSignedCertificate -Cert $sig.SignerCertificate -FilePath $FilePath
        } elseif ($status -ne 'Valid') {
            throw "Signature rejected for '$FilePath' (Status=$status): $($sig.StatusMessage)"
        }
    } else {
        if ($status -ne 'Valid' -or $null -eq $sig.SignerCertificate) {
            throw "Valid trusted Authenticode signature required for '$FilePath' (Status=$status; pass -AllowTestSigned only for test-signed VMs): $($sig.StatusMessage)"
        }
    }

    Write-Host "Signature verified ($(Split-Path -Leaf $FilePath)): Status=$status Subject=$($sig.SignerCertificate.Subject)"
}

function Invoke-InstallRollback {
    param(
        [Parameter(Mandatory = $true)][pscustomobject]$UpperFiltersSnapshot,
        [Parameter(Mandatory = $true)][bool]$ServiceExistedBefore,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$PreInstallPackages
    )
    # Fail closed before touching SCM or Driver Store: deleting strata_drv while Volume\UpperFilters
    # still references it causes 0x7B INACCESSIBLE_BOOT_DEVICE on the next boot.
    try {
        Restore-VolumeUpperFilters -Snapshot $UpperFiltersSnapshot
        Write-Host "Rollback restored pre-install Volume UpperFilters."
        $verifiedFilters = Get-VolumeUpperFilters
    } catch {
        [Console]::Error.WriteLine("Rollback aborted before modifying SCM or Driver Store: failed to restore or verify Volume UpperFilters: $($_.Exception.Message)")
        return
    }

    $verifiedValues = [string[]]@($verifiedFilters.Values)
    foreach ($entry in $verifiedValues) {
        if ($entry.Equals('strata_drv', [System.StringComparison]::OrdinalIgnoreCase)) {
            [Console]::Error.WriteLine("Rollback aborted before modifying SCM or Driver Store: Volume UpperFilters still contains strata_drv ($($verifiedValues -join ', ')); refusing to delete service or driver package to avoid 0x7B INACCESSIBLE_BOOT_DEVICE.")
            return
        }
    }

    if (-not $ServiceExistedBefore) {
        try {
            $postSvcState = [StrataInstallNative]::QueryServiceState('strata_drv')
            if ($postSvcState -eq 1) {
                $delRes = Invoke-NativeCapture -Command { & $scExe delete strata_drv }
                if ($delRes.ExitCode -ne 0 -and $delRes.ExitCode -ne 1060) {
                    [Console]::Error.WriteLine("Rollback warning: sc.exe delete strata_drv failed ($($delRes.ExitCode)): $($delRes.Lines | Out-String)")
                } else {
                    Write-Host "Rollback deleted newly registered strata_drv service."
                }
            } elseif ($postSvcState -ne -1) {
                [Console]::Error.WriteLine("Rollback warning: strata_drv service is active (state=$postSvcState); skipping sc.exe delete prior to reboot.")
            }
        } catch {
            [Console]::Error.WriteLine("Rollback warning: failed querying or deleting strata_drv service: $($_.Exception.Message)")
        }
    }

    try {
        $postPackages = [string[]]@(Get-StrataDriverPackages)
        foreach ($pkg in $postPackages) {
            $existed = $false
            foreach ($prePkg in $PreInstallPackages) {
                if ($pkg.Equals($prePkg, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $existed = $true
                    break
                }
            }
            if (-not $existed) {
                Write-Host "Rollback deleting newly staged driver package $pkg..."
                $rmRes = Invoke-NativeCapture -Command { & $pnputilExe /delete-driver $pkg }
                if ($rmRes.ExitCode -ne 0 -and $rmRes.ExitCode -ne 3010) {
                    [Console]::Error.WriteLine("Rollback warning: pnputil /delete-driver $pkg failed ($($rmRes.ExitCode)): $($rmRes.Lines | Out-String)")
                }
            }
        }
    } catch {
        [Console]::Error.WriteLine("Rollback warning: failed cleaning newly staged driver packages: $($_.Exception.Message)")
    }
}

if (-not (Test-Path -LiteralPath $DriverDir -PathType Container)) {
    [Console]::Error.WriteLine("Driver directory not found: '$DriverDir'.")
    exit 1
}

$resolvedDir = (Resolve-Path -LiteralPath $DriverDir).Path
$infPath = Join-Path $resolvedDir 'strata_drv.inf'
$sysPath = Join-Path $resolvedDir 'strata_drv.sys'
$catPath = Join-Path $resolvedDir 'strata_drv.cat'

foreach ($required in @($infPath, $sysPath, $catPath)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        [Console]::Error.WriteLine("Required driver artifact missing: '$required'.")
        exit 1
    }
}

if ($AllowTestSigned) {
    try {
        if (-not [StrataInstallNative]::IsTestSigningEnabled()) {
            [Console]::Error.WriteLine("Refusing -AllowTestSigned: Windows Test Signing (CODEINTEGRITY_OPTION_TESTSIGN) is disabled. Enable test signing (bcdedit /set testsigning on) and reboot before staging a test-signed boot-start driver.")
            exit 1
        }
    } catch {
        [Console]::Error.WriteLine("Failed to verify Windows Code Integrity test-signing state: $($_.Exception.Message)")
        exit 1
    }
}

try {
    Assert-AuthenticodeSigned -FilePath $sysPath -AllowTestSignedCert:$AllowTestSigned
    Assert-AuthenticodeSigned -FilePath $catPath -AllowTestSignedCert:$AllowTestSigned
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}

# Snapshot pre-install UpperFilters, SCM service presence, and staged driver store packages so
# a pnputil failure or filter-order violation can be rolled back best-effort before a reboot.
try {
    $beforeSnapshot = Get-VolumeUpperFilters
    $preServiceExisted = ([StrataInstallNative]::QueryServiceState('strata_drv') -ne -1)
    $prePackages = [string[]]@(Get-StrataDriverPackages)
} catch {
    [Console]::Error.WriteLine("Failed to capture pre-install snapshot: $($_.Exception.Message)")
    exit 1
}
Write-Host "Pre-install Volume UpperFilters: $(@($beforeSnapshot.Values) -join ', ')"

$prevPref = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = 0
    & $pnputilExe /add-driver $infPath /install
    $pnpExit = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $prevPref
}
if ($pnpExit -ne 0 -and $pnpExit -ne 3010) {
    [Console]::Error.WriteLine("pnputil /add-driver failed with exit code $pnpExit; rolling back pre-install state.")
    Invoke-InstallRollback -UpperFiltersSnapshot $beforeSnapshot -ServiceExistedBefore $preServiceExisted -PreInstallPackages $prePackages
    exit 1
}

$afterSnapshot = Get-VolumeUpperFilters
$afterList = [string[]]@($afterSnapshot.Values)
Write-Host "Post-install Volume UpperFilters: $($afterList -join ', ')"

$volsnapIndices = New-Object System.Collections.Generic.List[int]
$strataIndices = New-Object System.Collections.Generic.List[int]
for ($i = 0; $i -lt $afterList.Count; $i++) {
    if ($afterList[$i].Equals('volsnap', [System.StringComparison]::OrdinalIgnoreCase)) {
        $volsnapIndices.Add($i)
    }
    if ($afterList[$i].Equals('strata_drv', [System.StringComparison]::OrdinalIgnoreCase)) {
        $strataIndices.Add($i)
    }
}

$orderError = $null
if ($volsnapIndices.Count -eq 0) {
    $orderError = "volsnap is missing from Volume UpperFilters ($($afterList -join ', '))."
} elseif ($strataIndices.Count -ne 1) {
    $orderError = "Expected strata_drv exactly once in Volume UpperFilters, found $($strataIndices.Count) ($($afterList -join ', '))."
} elseif ($strataIndices[0] -le $volsnapIndices[$volsnapIndices.Count - 1]) {
    $orderError = "Invalid filter stack order: strata_drv (index $($strataIndices[0])) must follow volsnap (index $($volsnapIndices[$volsnapIndices.Count - 1])) in ($($afterList -join ', '))."
}

if ($null -ne $orderError) {
    [Console]::Error.WriteLine("Boot-safety check failed: $orderError Rolling back pre-install state.")
    Invoke-InstallRollback -UpperFiltersSnapshot $beforeSnapshot -ServiceExistedBefore $preServiceExisted -PreInstallPackages $prePackages
    exit 1
}

Write-Host "Verified Volume UpperFilters boot-safe order (volsnap precedes strata_drv)."
Write-Host "Driver staged and registered. Reboot Windows to activate strata_drv.sys (exit 3010)."
exit 3010
