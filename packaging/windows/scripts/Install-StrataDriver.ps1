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
        $allowed = ($status -eq 'Valid' -or $status -eq 'UnknownError') -and ($null -ne $sig.SignerCertificate)
        if (-not $allowed) {
            throw "Signature rejected for '$FilePath' (Status=$status, HasCert=$($null -ne $sig.SignerCertificate)): $($sig.StatusMessage)"
        }
    } else {
        if ($status -ne 'Valid' -or $null -eq $sig.SignerCertificate) {
            throw "Valid trusted Authenticode signature required for '$FilePath' (Status=$status; pass -AllowTestSigned only for test-signed VMs): $($sig.StatusMessage)"
        }
    }

    Write-Host "Signature verified ($(Split-Path -Leaf $FilePath)): Status=$status Subject=$($sig.SignerCertificate.Subject)"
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

try {
    Assert-AuthenticodeSigned -FilePath $sysPath -AllowTestSignedCert:$AllowTestSigned
    Assert-AuthenticodeSigned -FilePath $catPath -AllowTestSignedCert:$AllowTestSigned
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}

# Snapshot UpperFilters before pnputil touches the Volume class so any ordering violation can
# be rolled back atomically before a reboot occurs.
$beforeSnapshot = Get-VolumeUpperFilters
Write-Host "Pre-install Volume UpperFilters: $(@($beforeSnapshot.Values) -join ', ')"

$pnputil = Join-Path (Join-Path $env:SystemRoot 'System32') 'pnputil.exe'
$prevPref = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = 0
    & $pnputil /add-driver $infPath /install
    $pnpExit = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $prevPref
}
if ($pnpExit -ne 0 -and $pnpExit -ne 3010) {
    [Console]::Error.WriteLine("pnputil /add-driver failed with exit code $pnpExit; restoring Volume UpperFilters snapshot.")
    Restore-VolumeUpperFilters -Snapshot $beforeSnapshot
    exit 1
}

$afterSnapshot = Get-VolumeUpperFilters
$afterList = @($afterSnapshot.Values)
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
    [Console]::Error.WriteLine("Boot-safety check failed: $orderError Restoring pre-install Volume UpperFilters.")
    Restore-VolumeUpperFilters -Snapshot $beforeSnapshot
    exit 1
}

Write-Host "Verified Volume UpperFilters boot-safe order (volsnap precedes strata_drv)."
Write-Host "Driver staged and registered. Reboot Windows to activate strata_drv.sys (exit 3010)."
exit 3010
