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

$commonScript = Join-Path $PSScriptRoot 'StrataDriverCommon.ps1'
if (-not (Test-Path -LiteralPath $commonScript -PathType Leaf)) {
    [Console]::Error.WriteLine("Required shared script missing: '$commonScript'.")
    exit 1
}
. $commonScript

if (-not ('StrataInstallNative' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class StrataInstallNative {
    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEM_CODEINTEGRITY_INFORMATION {
        public uint Length;
        public uint CodeIntegrityOptions;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(
        int SystemInformationClass,
        ref SYSTEM_CODEINTEGRITY_INFORMATION SystemInformation,
        uint SystemInformationLength,
        out uint ReturnLength);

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
}
'@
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

function Resolve-KernelImagePath {
    param([Parameter(Mandatory = $true)][string]$RawImagePath)
    $expanded = [Environment]::ExpandEnvironmentVariables($RawImagePath)
    if ([string]::IsNullOrWhiteSpace($expanded)) {
        return $null
    }
    $systemRoot = $env:SystemRoot
    if ([string]::IsNullOrWhiteSpace($systemRoot)) {
        throw "SystemRoot environment variable is not set."
    }
    if ($expanded -imatch '^\\SystemRoot\\(.+)$') {
        return Join-Path $systemRoot $Matches[1]
    }
    if ($expanded -imatch '^\\\?\?\\([A-Za-z]:\\.+)$') {
        return $Matches[1]
    }
    if ($expanded -imatch '^System32\\(.+)$') {
        return Join-Path $systemRoot $expanded
    }
    if ($expanded -match '^[A-Za-z]:\\') {
        return $expanded
    }
    return $null
}

function Assert-StrataBootServiceReady {
    $svcSubKey = 'SYSTEM\CurrentControlSet\Services\strata_drv'
    $svcKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($svcSubKey, $false)
    if ($null -eq $svcKey) {
        throw "Service registry key HKLM:\$svcSubKey does not exist."
    }
    try {
        $startVal = $svcKey.GetValue('Start', $null)
        if (-not ($startVal -is [int]) -or $startVal -ne 0) {
            throw "Expected HKLM:\$svcSubKey\Start to be DWORD 0 (SERVICE_BOOT_START), found '$startVal'."
        }

        $errorControlVal = $svcKey.GetValue('ErrorControl', $null)
        if (-not ($errorControlVal -is [int]) -or $errorControlVal -ne 0) {
            throw "Expected HKLM:\$svcSubKey\ErrorControl to be DWORD 0 (SERVICE_ERROR_IGNORE), found '$errorControlVal'."
        }

        $deleteFlagVal = $svcKey.GetValue('DeleteFlag', $null)
        if ($null -ne $deleteFlagVal -and (-not ($deleteFlagVal -is [int]) -or $deleteFlagVal -ne 0)) {
            throw "HKLM:\$svcSubKey\DeleteFlag is set ('$deleteFlagVal'); service is marked for deletion on reboot."
        }

        $rawImagePath = $svcKey.GetValue('ImagePath', $null)
        if (-not ($rawImagePath -is [string]) -or [string]::IsNullOrWhiteSpace($rawImagePath)) {
            throw "HKLM:\$svcSubKey\ImagePath is missing or empty."
        }
    } finally {
        $svcKey.Close()
    }

    $resolvedImagePath = Resolve-KernelImagePath -RawImagePath $rawImagePath
    if ([string]::IsNullOrWhiteSpace($resolvedImagePath)) {
        throw "Unable to resolve HKLM:\$svcSubKey\ImagePath ('$rawImagePath') to a local on-disk path."
    }
    if (-not [System.IO.Path]::GetExtension($resolvedImagePath).Equals('.sys', [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Resolved HKLM:\$svcSubKey\ImagePath ('$resolvedImagePath') is not a .sys binary."
    }
    if (-not (Test-Path -LiteralPath $resolvedImagePath -PathType Leaf)) {
        throw "Resolved HKLM:\$svcSubKey\ImagePath binary does not exist on disk: '$resolvedImagePath' (raw: '$rawImagePath')."
    }
    return $resolvedImagePath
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
    if (Test-ListContains -Items $verifiedValues -Needle 'strata_drv') {
        [Console]::Error.WriteLine("Rollback aborted before modifying SCM or Driver Store: Volume UpperFilters still contains strata_drv ($($verifiedValues -join ', ')); refusing to delete service or driver package to avoid 0x7B INACCESSIBLE_BOOT_DEVICE.")
        return
    }

    # Gate pnputil /delete-driver on service absence so a DIRID 13 boot service never dangles at a deleted .sys.
    $canDeletePackages = $false
    $serviceRemainsPresent = $false
    try {
        $postSvcState = [StrataDriverNative]::QueryServiceState('strata_drv')
        if ($postSvcState -eq -1) {
            $canDeletePackages = $true
        } elseif (-not $ServiceExistedBefore -and $postSvcState -eq 1) {
            $delRes = Invoke-NativeCapture -Command { & $scExe delete strata_drv }
            if ($delRes.ExitCode -eq 1060) {
                Write-Host "Rollback confirmed newly registered strata_drv service is absent."
                $canDeletePackages = $true
            } elseif ($delRes.ExitCode -eq 0) {
                # sc.exe delete returns 0 even when open handles leave DeleteFlag=1; re-verify absence before deleting DIRID 13 files.
                $afterDelState = [StrataDriverNative]::QueryServiceState('strata_drv')
                if ($afterDelState -eq -1) {
                    Write-Host "Rollback deleted newly registered strata_drv service."
                    $canDeletePackages = $true
                } else {
                    [Console]::Error.WriteLine("Rollback warning: strata_drv service remains present after sc.exe delete (state=$afterDelState; likely pending DeleteFlag=1); preserving staged driver packages until post-reboot cleanup.")
                    $serviceRemainsPresent = $true
                }
            } else {
                [Console]::Error.WriteLine("Rollback warning: sc.exe delete strata_drv failed ($($delRes.ExitCode)): $($delRes.Lines | Out-String)")
                $serviceRemainsPresent = $true
            }
        } else {
            if ($ServiceExistedBefore) {
                [Console]::Error.WriteLine("Rollback warning: pre-existing strata_drv service remains present (state=$postSvcState); preserving staged driver packages until post-reboot cleanup.")
            } else {
                [Console]::Error.WriteLine("Rollback warning: strata_drv service is active (state=$postSvcState); skipping sc.exe delete and driver package deletion prior to reboot.")
            }
            $serviceRemainsPresent = $true
        }
    } catch {
        [Console]::Error.WriteLine("Rollback warning: failed querying or deleting strata_drv service: $($_.Exception.Message)")
        $serviceRemainsPresent = $true
    }

    if ($serviceRemainsPresent) {
        try {
            $cfgRes = Invoke-NativeCapture -Command { & $scExe config strata_drv start= disabled }
            if ($cfgRes.ExitCode -eq 0) {
                Write-Host "Rollback disabled boot-start service strata_drv (takes effect on reboot)."
            } elseif ($cfgRes.ExitCode -eq 1072) {
                Write-Host "Rollback note: strata_drv service is already marked for deletion on reboot (ERROR_SERVICE_MARKED_FOR_DELETE)."
            } elseif ($cfgRes.ExitCode -ne 1060) {
                [Console]::Error.WriteLine("Rollback warning: sc.exe config strata_drv start= disabled failed ($($cfgRes.ExitCode)): $($cfgRes.Lines | Out-String)")
            }
        } catch {
            [Console]::Error.WriteLine("Rollback warning: failed disabling strata_drv service: $($_.Exception.Message)")
        }
        [Console]::Error.WriteLine("Rollback note: strata_drv service remains present; skipping pnputil /delete-driver to avoid a dangling DIRID 13 ImagePath. Reboot Windows, then run Uninstall-StrataDriver.ps1 -Finalize.")
        return
    }

    if ($canDeletePackages) {
        try {
            $postPackages = Get-StrataDriverPackages
            foreach ($pkg in $postPackages) {
                if (-not (Test-ListContains -Items $PreInstallPackages -Needle $pkg)) {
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
}

if (-not (Test-Path -LiteralPath $DriverDir -PathType Container)) {
    [Console]::Error.WriteLine("Driver directory not found: '$DriverDir'.")
    exit 1
}

$resolvedDir = (Resolve-Path -LiteralPath $DriverDir).ProviderPath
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
    $preServiceExisted = ([StrataDriverNative]::QueryServiceState('strata_drv') -ne -1)
    $prePackages = Get-StrataDriverPackages
} catch {
    [Console]::Error.WriteLine("Failed to capture pre-install snapshot: $($_.Exception.Message)")
    exit 1
}
Write-Host "Pre-install Volume UpperFilters: $(@($beforeSnapshot.Values) -join ', ')"

try {
    $pnpRes = Invoke-NativeCapture -Command { & $pnputilExe /add-driver $infPath /install }
} catch {
    [Console]::Error.WriteLine("pnputil /add-driver failed to execute: $($_.Exception.Message); rolling back pre-install state.")
    Invoke-InstallRollback -UpperFiltersSnapshot $beforeSnapshot -ServiceExistedBefore $preServiceExisted -PreInstallPackages $prePackages
    exit 1
}
foreach ($line in $pnpRes.Lines) {
    Write-Host ([string]$line)
}
if ($pnpRes.ExitCode -ne 0 -and $pnpRes.ExitCode -ne 3010) {
    [Console]::Error.WriteLine("pnputil /add-driver failed with exit code $($pnpRes.ExitCode); rolling back pre-install state.")
    Invoke-InstallRollback -UpperFiltersSnapshot $beforeSnapshot -ServiceExistedBefore $preServiceExisted -PreInstallPackages $prePackages
    exit 1
}

try {
    $afterSnapshot = Get-VolumeUpperFilters
} catch {
    [Console]::Error.WriteLine("Boot-safety check failed: unable to read post-install Volume UpperFilters: $($_.Exception.Message) Rolling back pre-install state.")
    Invoke-InstallRollback -UpperFiltersSnapshot $beforeSnapshot -ServiceExistedBefore $preServiceExisted -PreInstallPackages $prePackages
    exit 1
}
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

try {
    $verifiedImagePath = Assert-StrataBootServiceReady
} catch {
    [Console]::Error.WriteLine("Boot-safety check failed: $($_.Exception.Message) Rolling back pre-install state.")
    Invoke-InstallRollback -UpperFiltersSnapshot $beforeSnapshot -ServiceExistedBefore $preServiceExisted -PreInstallPackages $prePackages
    exit 1
}

Write-Host "Verified strata_drv boot-start service registration ($verifiedImagePath)."
Write-Host "Driver staged and registered. Reboot Windows to activate strata_drv.sys (exit 3010)."
exit 3010
