<!-- SPDX-License-Identifier: CC0-1.0 -->

# `strata-drv` — Windows Volume CBT UpperFilter Driver

Minimal, hardened C WDK KMDF 1.33+ `Volume` class `UpperFilter` (`strata_drv.sys`, service `strata_drv`, control device `\\.\MesaStrataCbt`) placed strictly above `volsnap.sys` to track 64 KiB block writes and destructive DSM/TRIM ranges in preallocated `NonPagedNx` RAM (4 MiB/TiB, Model 1A default, with optional Model 1B `LastChanceShutdown` persistence to a dedicated 16–64 MiB raw GPT partition).

## Host Verification (Linux Devbox)

Run ASan/UBSan + TSan concurrent stress tests, MinGW cross-compilation, `cppcheck`, and `clang-format` checks on the portable C11 core and kernel driver sources:

```bash
make -C drivers/strata-drv check
```

## Windows WDK Build & Static Analysis

Prerequisites: Visual Studio 2022+ with C++ desktop/driver toolsets and Windows Driver Kit `10.0.26100` or later (x64, KMDF 1.33+). Run from an **x64 Native Tools Command Prompt** inside `drivers\strata-drv`:

```powershell
# 1. Build Release|x64 with /W4 /WX /KERNEL /guard:cf /Qspectre /analyze + /CETCOMPAT /INTEGRITYCHECK
msbuild strata_drv.vcxproj /p:Configuration=Release /p:Platform=x64 /p:RunCodeAnalysis=true

# 2. Validate Desktop primitive Volume UpperFilter INF (DIRID 13; WDK 10.0.26100 removed /d —
#    /h validates WHQL Desktop drivers, while /w Universal rejects class UpperFilters as expected)
infverif /v /h /stampinf strata_drv.inf
infverif /v /h x64\Release\strata_drv\strata_drv.inf

# 3. CodeQL Windows Driver queries (recommended suite; Static Driver Verifier was retired by
#    Microsoft in WDK 10.0.26100 / VS 2022+ and superseded by /analyze + CodeQL)
codeql database create strata_drv_db --language=cpp --command="msbuild strata_drv.vcxproj /t:Rebuild /p:Configuration=Release /p:Platform=x64 /p:RunCodeAnalysis=false"
codeql database analyze strata_drv_db microsoft/windows-drivers:windows-driver-suites/recommended.qls --format=sarif-latest --output=strata_drv.sarif
```

## Signing (External)

`strata_drv.vcxproj` leaves `<SignMode>Off</SignMode>`. Driver signing (test-signing in a checkpointed Hyper-V Gen 2 VM with Secure Boot off and `bcdedit /set testsigning on`, or production WHQL / Microsoft Attestation signing) is strictly external to this build:

```powershell
# Example test-signing of the built driver package (owner-managed certificate)
signtool sign /fd sha256 /f <cert.pfx> /p <password> x64\Release\strata_drv\strata_drv.sys
signtool sign /fd sha256 /f <cert.pfx> /p <password> x64\Release\strata_drv\strata_drv.cat
```

## Safe Install, Verification & Uninstall Order

Always snapshot/checkpoint a Hyper-V test VM (`Checkpoint-VM`) before loading a boot-start storage filter, and attach `kdnet` WinDbg + Driver Verifier (`verifier /flags 0x02000000 /driver strata_drv.sys`).

### Install
```powershell
# Stage and install the signed driver package
pnputil /add-driver x64\Release\strata_drv\strata_drv.inf /install

# CRITICAL: verify Volume\UpperFilters lists volsnap BEFORE strata_drv before rebooting
(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{71A27CDD-812A-11D0-BEC7-08002BE2092F}').UpperFilters

# Reboot so strata_drv attaches above volsnap.sys
Restart-Computer
```

After reboot, verify read BypassIO (DirectStorage) remains enabled and `strata_drv` reports tracking:
```powershell
fsutil bypassio state C:
strata.exe driver status
```

### Emergency Fail-Open Controls
- **Registry kill switch:** Set `HKLM\SYSTEM\CurrentControlSet\Services\strata_drv\Parameters\DisableTracking = 1` (`REG_DWORD`) and reboot (also editable offline from WinRE via `reg load`).
- **3-strike boot guard:** Three consecutive boots without a healthy `strata-svc` `IOCTL_STRATA_CHECKIN` automatically trip pure passthrough mode (`ErrorControl = 0`, never halting Windows boot). Starting `strata-svc` clears `BootStrikeCount = 0` for the next boot.

### Safe Uninstall (Strict Order)
Never delete the `strata_drv` service or binary while `strata_drv` is still listed in `Volume\UpperFilters`. For scripted 2-phase removal, use `Uninstall-StrataDriver.ps1` (in `packaging\windows\scripts\` or `%ProgramFiles%\Strata\scripts\`): run without flags before reboot, then rerun with `-Finalize` after reboot. Manual equivalent:

```powershell
# 1. Remove ONLY strata_drv from Volume\UpperFilters first (leaving volsnap intact)
$path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{71A27CDD-812A-11D0-BEC7-08002BE2092F}'
$filters = (Get-ItemProperty $path).UpperFilters | Where-Object { $_ -ne 'strata_drv' }
Set-ItemProperty $path -Name UpperFilters -Value ([string[]]$filters)

# 2. Verify strata_drv is gone and volsnap remains
(Get-ItemProperty $path).UpperFilters

# 3. Disable boot-start loading so winload.efi skips strata_drv.sys on the next boot
sc.exe config strata_drv start= disabled

# 4. Reboot so strata_drv.sys detaches cleanly before deleting the service and Driver Store package
Restart-Computer

# 5. After reboot, delete the service and remove the staged package from the Driver Store
sc.exe delete strata_drv
pnputil /delete-driver <oemXX.inf>
```
