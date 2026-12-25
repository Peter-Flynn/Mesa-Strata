# SPDX-License-Identifier: CC0-1.0
[CmdletBinding()]
param(
    [string]$Version,
    [string]$OutDir,
    [switch]$SkipBuild
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).ProviderPath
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

if ($Version -notmatch '^(\d+)\.(\d+)\.(\d+)$') {
    throw "Invalid MSI ProductVersion '$Version'; expected 3-part Major.Minor.Build (for example, 0.1.0; MSI MajorUpgrade ignores a 4th field)."
}
$verMajor = 0
$verMinor = 0
$verBuild = 0
if (-not [int]::TryParse($Matches[1], [ref]$verMajor) -or
    -not [int]::TryParse($Matches[2], [ref]$verMinor) -or
    -not [int]::TryParse($Matches[3], [ref]$verBuild) -or
    $verMajor -lt 0 -or $verMajor -gt 255 -or
    $verMinor -lt 0 -or $verMinor -gt 255 -or
    $verBuild -lt 0 -or $verBuild -gt 65535) {
    throw "Invalid MSI ProductVersion '$Version'; Major and Minor must be 0..255 and Build must be 0..65535."
}

if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $repoRoot 'dist'
}
if (-not (Test-Path -LiteralPath $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}
$outDirResolved = (Resolve-Path -LiteralPath $OutDir).ProviderPath

function Invoke-External {
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][scriptblock]$Command
    )
    $prevPref = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        # Sentinel -1 catches failed launches under Continue where LASTEXITCODE is not updated.
        $global:LASTEXITCODE = -1
        & $Command
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevPref
    }
    if ($null -eq $exitCode -or $exitCode -eq -1) {
        throw "$Label failed to launch or exited with -1."
    }
    if ($exitCode -ne 0) {
        throw "$Label failed with exit code $exitCode."
    }
}

function Invoke-NativeCapture {
    param([Parameter(Mandatory = $true)][scriptblock]$Command)
    $prevPref = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        # Sentinel -1 catches failed launches under Continue where LASTEXITCODE is not updated.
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

function Resolve-DumpbinPath {
    $cmd = Get-Command dumpbin.exe -ErrorAction SilentlyContinue
    if ($null -ne $cmd) {
        return $cmd.Source
    }

    if (-not [string]::IsNullOrWhiteSpace(${env:ProgramFiles(x86)})) {
        $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
        if (Test-Path -LiteralPath $vswhere -PathType Leaf) {
            $vsRes = Invoke-NativeCapture -Command {
                & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
            }
            $vsPaths = @($vsRes.Lines | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ -ne '' })
            if ($vsRes.ExitCode -eq 0 -and $vsPaths.Count -gt 0) {
                $msvcRoot = Join-Path $vsPaths[0] 'VC\Tools\MSVC'
                if (Test-Path -LiteralPath $msvcRoot -PathType Container) {
                    $candidates = @(
                        Get-ChildItem -LiteralPath $msvcRoot -Directory | ForEach-Object {
                            $candidateExe = Join-Path $_.FullName 'bin\Hostx64\x64\dumpbin.exe'
                            if (Test-Path -LiteralPath $candidateExe -PathType Leaf) {
                                $parsedVer = $null
                                [void][System.Version]::TryParse($_.Name, [ref]$parsedVer)
                                [pscustomobject]@{
                                    Version = if ($null -ne $parsedVer) { $parsedVer } else { New-Object System.Version -ArgumentList 0, 0 }
                                    Name    = $_.Name
                                    Path    = $candidateExe
                                }
                            }
                        } | Sort-Object -Property Version, Name -Descending
                    )
                    if ($candidates.Count -gt 0) {
                        return $candidates[0].Path
                    }
                }
            }
        }
    }

    throw "dumpbin.exe not found on PATH or via vswhere.exe (Microsoft.VisualStudio.Component.VC.Tools.x86.x64); install Visual Studio C++ x64 build tools or run from an x64 Native Tools Command Prompt."
}

function Assert-DllImports {
    param(
        [Parameter(Mandatory = $true)][string]$DumpbinPath,
        [Parameter(Mandatory = $true)][string]$ExePath,
        [Parameter(Mandatory = $true)][string]$ForbiddenPattern,
        [Parameter(Mandatory = $true)][string]$ProfileName
    )
    $dumpRes = Invoke-NativeCapture -Command { & $DumpbinPath /imports $ExePath }
    if ($dumpRes.ExitCode -ne 0) {
        throw "dumpbin /imports failed ($($dumpRes.ExitCode)) for '$ExePath':`n$($dumpRes.Lines | Out-String)"
    }

    $dlls = New-Object System.Collections.Generic.List[string]
    foreach ($line in $dumpRes.Lines) {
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
$defaultTargetDir = Join-Path $repoRoot 'target'
$winreTargetDir = Join-Path $repoRoot 'target-winre'
$svcReleaseDir = Join-Path (Join-Path $defaultTargetDir $targetTriple) 'release'
$winreReleaseDir = Join-Path (Join-Path $winreTargetDir $targetTriple) 'release'

if (-not $SkipBuild) {
    if ($null -eq (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw "cargo not found on PATH."
    }

    Push-Location -LiteralPath $repoRoot
    try {
        # Clear all Cargo rustflags env vars so +crt-static applies exclusively to strata-restore.
        $rustFlagsVars = @(
            'RUSTFLAGS',
            'CARGO_ENCODED_RUSTFLAGS',
            'CARGO_BUILD_RUSTFLAGS',
            'CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS'
        )
        $savedRustFlags = @{}
        foreach ($varName in $rustFlagsVars) {
            $savedRustFlags[$varName] = [Environment]::GetEnvironmentVariable($varName, 'Process')
        }
        try {
            foreach ($varName in $rustFlagsVars) {
                [Environment]::SetEnvironmentVariable($varName, $null, 'Process')
            }
            Write-Host "Building strata-svc, strata-cli, and strata-ui (--release, $targetTriple, target-dir=$defaultTargetDir)..."
            Invoke-External -Label 'cargo build (strata-svc, strata-ui)' -Command {
                & cargo build --release --target $targetTriple --target-dir $defaultTargetDir -p strata-svc -p strata-ui
            }

            Write-Host "Building strata-restore (--release, +crt-static, target-dir=$winreTargetDir)..."
            [Environment]::SetEnvironmentVariable('RUSTFLAGS', '-C target-feature=+crt-static', 'Process')
            Invoke-External -Label 'cargo build (strata-restore static WinRE)' -Command {
                & cargo build --release --target $targetTriple --target-dir $winreTargetDir -p strata-restore
            }
        } finally {
            foreach ($varName in $rustFlagsVars) {
                [Environment]::SetEnvironmentVariable($varName, $savedRustFlags[$varName], 'Process')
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

$dumpbinPath = Resolve-DumpbinPath

$session0Forbidden = '^(user32|gdi32|shell32)\.dll$'
$winreForbidden = '^(vcruntime.*|ucrtbase.*|api-ms-win-crt-.*|ole32|oleaut32|userenv|crypt32|setupapi|vssapi|virtdisk|user32|gdi32|shell32|rpcrt4)\.dll$'

Assert-DllImports -DumpbinPath $dumpbinPath -ExePath $svcExe -ForbiddenPattern $session0Forbidden -ProfileName 'Session-0'
Assert-DllImports -DumpbinPath $dumpbinPath -ExePath $cliExe -ForbiddenPattern $session0Forbidden -ProfileName 'CLI'
Assert-DllImports -DumpbinPath $dumpbinPath -ExePath $restoreExe -ForbiddenPattern $winreForbidden -ProfileName 'WinRE static'

$scriptsSrcDir = Join-Path $PSScriptRoot 'scripts'
$driverScriptNames = @(
    'StrataDriverCommon.ps1',
    'Install-StrataDriver.ps1',
    'Uninstall-StrataDriver.ps1'
)
foreach ($scriptName in $driverScriptNames) {
    $scriptFile = Join-Path $scriptsSrcDir $scriptName
    if (-not (Test-Path -LiteralPath $scriptFile -PathType Leaf)) {
        throw "Expected driver lifecycle script not found: '$scriptFile'."
    }
}

$stageDir = Join-Path $defaultTargetDir 'msi-stage'
$stageScriptsDir = Join-Path $stageDir 'scripts'
if (Test-Path -LiteralPath $stageDir) {
    Remove-Item -LiteralPath $stageDir -Recurse -Force
}
New-Item -ItemType Directory -Path $stageScriptsDir -Force | Out-Null

Copy-Item -LiteralPath $svcExe -Destination (Join-Path $stageDir 'strata-svc.exe') -Force
Copy-Item -LiteralPath $cliExe -Destination (Join-Path $stageDir 'strata.exe') -Force
Copy-Item -LiteralPath $uiExe -Destination (Join-Path $stageDir 'strata-ui.exe') -Force
Copy-Item -LiteralPath $restoreExe -Destination (Join-Path $stageDir 'strata-restore.exe') -Force
foreach ($scriptName in $driverScriptNames) {
    Copy-Item -LiteralPath (Join-Path $scriptsSrcDir $scriptName) -Destination (Join-Path $stageScriptsDir $scriptName) -Force
}

if ($null -eq (Get-Command dotnet -ErrorAction SilentlyContinue)) {
    throw "dotnet SDK not found on PATH; install the .NET SDK to build MesaStrata.wixproj."
}

$wixprojPath = Join-Path $PSScriptRoot 'MesaStrata.wixproj'
$outputName = "MesaStrata-$Version-x64"
$msiWorkOut = Join-Path (Join-Path $repoRoot 'target') 'msi-out'
if (Test-Path -LiteralPath $msiWorkOut) {
    Remove-Item -LiteralPath $msiWorkOut -Recurse -Force
}
New-Item -ItemType Directory -Path $msiWorkOut -Force | Out-Null
$msiPath = Join-Path $outDirResolved "$outputName.msi"

# Build into an isolated target\msi-out directory with --no-incremental so changing only
# -Version (for example, 0.1.0 then 0.1.1 -SkipBuild) always recompiles MesaStrata.wxs
# without MSBuild Clean deleting prior MSIs from $OutDir.
Write-Host "Building MSI '$msiPath' (ProductVersion=$Version) via MesaStrata.wixproj..."
Invoke-External -Label 'dotnet build (MesaStrata.wixproj)' -Command {
    & dotnet build $wixprojPath -c Release --no-incremental "-p:StageDir=$stageDir" "-p:ProductVersion=$Version" "-p:OutputName=$outputName" -o $msiWorkOut
}

$builtMsiPath = Join-Path $msiWorkOut "$outputName.msi"
if (-not (Test-Path -LiteralPath $builtMsiPath -PathType Leaf)) {
    throw "dotnet build succeeded but expected MSI output was not created: '$builtMsiPath'."
}
Copy-Item -LiteralPath $builtMsiPath -Destination $msiPath -Force

$msiHash = (Get-FileHash -LiteralPath $msiPath -Algorithm SHA256).Hash
Write-Host "Built $msiPath"
Write-Host "SHA-256: $msiHash"
