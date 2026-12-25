# SPDX-License-Identifier: CC0-1.0
[CmdletBinding()]
param(
    [string]$Version,
    [string]$OutDir,
    [switch]$SkipBuild
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$cargoTomlPath = Join-Path $repoRoot 'Cargo.toml'

if ([string]::IsNullOrWhiteSpace($Version)) {
    if (-not (Test-Path -LiteralPath $cargoTomlPath -PathType Leaf)) {
        throw "Root Cargo.toml not found at '$cargoTomlPath'."
    }
    $inWorkspacePackage = $false
    foreach ($line in (Get-Content -LiteralPath $cargoTomlPath)) {
        if ($line -match '^\s*\[(.+?)\]\s*$') {
            $inWorkspacePackage = ($Matches[1].Trim() -eq 'workspace.package')
            continue
        }
        if ($inWorkspacePackage -and $line -match '^\s*version\s*=\s*"([^"]+)"') {
            $Version = $Matches[1].Trim()
            break
        }
    }
    if ([string]::IsNullOrWhiteSpace($Version)) {
        throw "Failed to parse [workspace.package] version from '$cargoTomlPath'."
    }
}

if ($Version -notmatch '^\d+\.\d+\.\d+(\.\d+)?$') {
    throw "Invalid MSI version '$Version'; expected numeric dotted version (for example, 0.1.0)."
}

if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $repoRoot 'dist'
}
if (-not (Test-Path -LiteralPath $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}
$outDirResolved = (Resolve-Path -LiteralPath $OutDir).Path

function Invoke-External {
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][scriptblock]$Command
    )
    $prevPref = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $global:LASTEXITCODE = 0
        & $Command
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevPref
    }
    if ($exitCode -ne 0) {
        throw "$Label failed with exit code $exitCode."
    }
}

function Assert-DllImports {
    param(
        [Parameter(Mandatory = $true)][string]$ExePath,
        [Parameter(Mandatory = $true)][string]$ForbiddenPattern,
        [Parameter(Mandatory = $true)][string]$ProfileName
    )
    $prevPref = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $global:LASTEXITCODE = 0
        $lines = & dumpbin.exe /imports $ExePath 2>&1
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevPref
    }
    if ($exitCode -ne 0) {
        throw "dumpbin /imports failed ($exitCode) for '$ExePath':`n$($lines | Out-String)"
    }

    $dlls = New-Object System.Collections.Generic.List[string]
    foreach ($line in $lines) {
        if (([string]$line) -match '^\s+([^\s\\/:]+\.dll)\s*$') {
            $dlls.Add($Matches[1])
        }
    }
    if ($dlls.Count -eq 0) {
        throw "dumpbin /imports parsed zero DLL imports for '$ExePath'; verify MSVC dumpbin output."
    }

    $forbidden = @($dlls | Where-Object { $_ -imatch $ForbiddenPattern } | Select-Object -Unique)
    if ($forbidden.Count -gt 0) {
        throw "Forbidden $ProfileName DLL import(s) in '$ExePath': $($forbidden -join ', ')"
    }
    Write-Host "Verified $ProfileName imports for $(Split-Path -Leaf $ExePath): $($dlls.Count) DLL(s), zero forbidden."
}

$targetTriple = 'x86_64-pc-windows-msvc'
$winreTargetDir = Join-Path $repoRoot 'target-winre'
$svcReleaseDir = Join-Path (Join-Path (Join-Path $repoRoot 'target') $targetTriple) 'release'
$winreReleaseDir = Join-Path (Join-Path $winreTargetDir $targetTriple) 'release'

if (-not $SkipBuild) {
    if ($null -eq (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw "cargo not found on PATH."
    }

    Push-Location -LiteralPath $repoRoot
    try {
        # Clear any caller-provided RUSTFLAGS while building normal userspace binaries so
        # +crt-static applies exclusively to the WinRE strata-restore target.
        $prevRustFlags = $env:RUSTFLAGS
        try {
            Remove-Item Env:\RUSTFLAGS -ErrorAction SilentlyContinue
            Write-Host "Building strata-svc, strata-cli, and strata-ui (--release, $targetTriple)..."
            Invoke-External -Label 'cargo build (strata-svc, strata-ui)' -Command {
                & cargo build --release --target $targetTriple -p strata-svc -p strata-ui
            }

            Write-Host "Building strata-restore (--release, +crt-static, target-dir=$winreTargetDir)..."
            $env:RUSTFLAGS = '-C target-feature=+crt-static'
            Invoke-External -Label 'cargo build (strata-restore static WinRE)' -Command {
                & cargo build --release --target $targetTriple --target-dir $winreTargetDir -p strata-restore
            }
        } finally {
            if ($null -eq $prevRustFlags) {
                Remove-Item Env:\RUSTFLAGS -ErrorAction SilentlyContinue
            } else {
                $env:RUSTFLAGS = $prevRustFlags
            }
        }
    } finally {
        Pop-Location
    }
}

$svcExe = Join-Path $svcReleaseDir 'strata-svc.exe'
$cliExe = Join-Path $svcReleaseDir 'strata-cli.exe'
$uiExe = Join-Path $svcReleaseDir 'strata-ui.exe'
$restoreExe = Join-Path $winreReleaseDir 'strata-restore.exe'

foreach ($bin in @($svcExe, $cliExe, $uiExe, $restoreExe)) {
    if (-not (Test-Path -LiteralPath $bin -PathType Leaf)) {
        throw "Expected release binary not found: '$bin'."
    }
}

if ($null -eq (Get-Command dumpbin.exe -ErrorAction SilentlyContinue)) {
    throw "dumpbin.exe not found on PATH; run from an x64 Native Tools Command Prompt."
}

$session0Forbidden = '^(user32|gdi32|shell32)\.dll$'
$winreForbidden = '^(vcruntime.*|ucrtbase.*|api-ms-win-crt-.*|ole32|oleaut32|userenv|crypt32|setupapi|vssapi|user32|gdi32|shell32|rpcrt4)\.dll$'

Assert-DllImports -ExePath $svcExe -ForbiddenPattern $session0Forbidden -ProfileName 'Session-0'
Assert-DllImports -ExePath $cliExe -ForbiddenPattern $session0Forbidden -ProfileName 'CLI'
Assert-DllImports -ExePath $restoreExe -ForbiddenPattern $winreForbidden -ProfileName 'WinRE static'

$scriptsSrcDir = Join-Path $PSScriptRoot 'scripts'
$installScriptSrc = Join-Path $scriptsSrcDir 'Install-StrataDriver.ps1'
$uninstallScriptSrc = Join-Path $scriptsSrcDir 'Uninstall-StrataDriver.ps1'
foreach ($scriptFile in @($installScriptSrc, $uninstallScriptSrc)) {
    if (-not (Test-Path -LiteralPath $scriptFile -PathType Leaf)) {
        throw "Expected driver lifecycle script not found: '$scriptFile'."
    }
}

$stageDir = Join-Path (Join-Path $repoRoot 'target') 'msi-stage'
$stageScriptsDir = Join-Path $stageDir 'scripts'
if (Test-Path -LiteralPath $stageDir) {
    Remove-Item -LiteralPath $stageDir -Recurse -Force
}
New-Item -ItemType Directory -Path $stageScriptsDir -Force | Out-Null

Copy-Item -LiteralPath $svcExe -Destination (Join-Path $stageDir 'strata-svc.exe') -Force
Copy-Item -LiteralPath $cliExe -Destination (Join-Path $stageDir 'strata.exe') -Force
Copy-Item -LiteralPath $uiExe -Destination (Join-Path $stageDir 'strata-ui.exe') -Force
Copy-Item -LiteralPath $restoreExe -Destination (Join-Path $stageDir 'strata-restore.exe') -Force
Copy-Item -LiteralPath $installScriptSrc -Destination (Join-Path $stageScriptsDir 'Install-StrataDriver.ps1') -Force
Copy-Item -LiteralPath $uninstallScriptSrc -Destination (Join-Path $stageScriptsDir 'Uninstall-StrataDriver.ps1') -Force

if ($null -eq (Get-Command wix -ErrorAction SilentlyContinue)) {
    throw "wix CLI not found on PATH; install WiX Toolset v5/v6 and WixToolset.Util.wixext."
}

$wxsPath = Join-Path $PSScriptRoot 'MesaStrata.wxs'
$msiPath = Join-Path $outDirResolved "MesaStrata-$Version-x64.msi"

Write-Host "Building MSI '$msiPath' (ProductVersion=$Version)..."
Invoke-External -Label 'wix build' -Command {
    & wix build -arch x64 -ext WixToolset.Util.wixext -d "StageDir=$stageDir" -d "ProductVersion=$Version" -o $msiPath $wxsPath
}

if (-not (Test-Path -LiteralPath $msiPath -PathType Leaf)) {
    throw "wix build succeeded but expected MSI output was not created: '$msiPath'."
}

$msiHash = (Get-FileHash -LiteralPath $msiPath -Algorithm SHA256).Hash
Write-Host "Built $msiPath"
Write-Host "SHA-256: $msiHash"
