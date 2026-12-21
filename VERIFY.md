# VERIFY

Checks the dev sandbox cannot run (no Nix daemon, no KVM, no real OpenZFS kernel module). Run commands from the repository root on `staging`.

Quick full NixOS KVM suite:

```sh
nix build -L .#checks.x86_64-linux.{fmt,clippy,package,vm-backup-restore,vm-crash-resume}
```

Devbox baseline verified in the sandbox (Linux userspace + fake ZFS + C11 CBT driver core + Windows cross-check):
`make -C drivers/strata-drv check`, `cargo fmt --all -- --check`, `rustfmt --check --edition 2024 $(find crates fuzz -name '*.rs')`, `cargo test -p strata-netd --test worker`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo clippy --workspace --all-targets --features strata-zfs/lzc,strata-zfsd/lzc,strata-client/lzc -- -D warnings`, `cargo test --workspace`, `cargo clippy -p strata-proto -p strata-blockio -p strata-svc --target x86_64-pc-windows-gnu -- -D warnings`, `cargo build -p strata-svc --target x86_64-pc-windows-gnu`, `x86_64-w64-mingw32-objdump -p target/x86_64-pc-windows-gnu/debug/{strata-svc,strata-cli}.exe | grep -i 'DLL Name:'` (zero `user32`/`gdi32`/`shell32`), `cargo check --manifest-path fuzz/Cargo.toml`, `cargo clippy --manifest-path fuzz/Cargo.toml -- -D warnings`.

## Nix package, clippy (with `lzc`) and pure offline build

Verifies pure offline Nix builds (`aws-lc-sys`, `zstd-sys`, `libzfs_core`/`libnvpair`), `checkType = "debug"` test isolation, all eight release binaries installed in `$out/bin/` (`strata`, `strata-init`, `strata-mountd`, `strata-netd`, `strata-open`, `strata-server`, `strata-zfsd`, `strata-zvalidate`) with zero `STRATA_FAULT` symbols and `libzfs_core` linked into `strata-zfsd` and `strata`, `fmt`, and `clippy` with and without `strata-zfs/lzc,strata-zfsd/lzc,strata-client/lzc`. The dev sandbox has no Nix daemon.

```sh
nix build -L .#checks.x86_64-linux.{fmt,clippy,package}
```

Expected: exit status 0 for all three checks; `$out/bin/` of `package` contains all eight executables with no `STRATA_FAULT` symbols and `libzfs_core` dynamic linkage on `strata-zfsd` and `strata`.

Latest result: not run yet.

## Real-ZFS backup, restore, PR `#18861` overlay, block storage and isolation

Verifies the full dataset, zvol, and Model B block paths on real OpenZFS 2.4.4 with the `nix/patches/openzfs-18861-receive-spill-oob.patch` kernel module overlay (`boot.zfs.modulePackage`): Option C TLS 1.3 Server-RPK (`X25519MLKEM768` + AES-256-GCM) with prefix-locked `SignTlsServerVerify` IPC, `zfsd`-enforced Ed25519 auth (key rotation, wrong key and wrong server pin rejection without lockout, `Role::RestoreOnly` via offline `recoveryPublicKeys` and `strata-server restore-token` / `revoke` over `admin.sock`), `libzfs_core` calls (`lzc_get_holds`, retryable init, partial-failure retention destroy), killable `Job::Child` restore `zfs send`, `zfs allow` delegation preservation and local `zfs promote` on incremental clone `restore --replace`, systemd hardening of `strata-init` / `strata-client-init` (non-mount-namespace directives), `strata-zfsd` (no `/var/lib/strata/blk` `ReadWritePaths`), `strata-netd` (+ `--worker` seccomp + `strata-zfsd.socket` ordering), `strata-mountd` (`PrivateNetwork=true`, `RuntimeDirectoryPreserve=yes`, `SO_PEERCRED`, host-namespace `zfs mount`, `ZFS_SUPER_MAGIC`-verified `dir_fd` over `SCM_RIGHTS`, `_clones` cleanup), `strata-open` (`PrivateNetwork=true`, `0700` `/run/strata-open`, startup stale mount sweep, `SO_PEERCRED`, ZFS snapshot RO `nosuid,nodev,noexec` mount, bounded `ext4` pre-freeze setup + `FIFREEZE`→`O_DIRECT`→sparse `memfd`→`FITHAW`, `vfat` `syncfs` + `BLKFLSBUF` + `POSIX_FADV_DONTNEED` live read), `strata-backup@` (`StateDirectory=strata-client`, `strata-client-net.socket` ordering), `strata-client-net@` (zero keys), and non-root `strata-stale.service` spanning `ds/` and `blk/`, `randomizedDelaySec` / `staleAfter` / `TZ=UTC` interval reporting, full + incremental + resumed raw encrypted OpenZFS 2.4.4 `NV_ENCODE_NATIVE` streams, `strata-zvalidate` exit codes (`0`/`1`/`2`) and malformed-stream rejection leaving zero `%recv` state, single-dataset block storage (`direct=disabled` + `O_DIRECT` `DMU_UNCACHEDIO`, `recordsize=64K` default and `128K` via `blockSources`, `compression=zstd-3`, `checksum=blake3`, `logbias=throughput` on `blk`, `0400` file modes between sessions, zero-TXG stat-cache skip, incremental two-step resync + hole punch + non-aligned resize, `Full` and `Role::RestoreOnly` `--delta` restore), independent-sibling `<source>.g<N>` dataset and block rebase (`origin == "-"`), and `volmode=none` (no `/dev/zvol` nodes). Note: real LVM (thick and thin LV) snapshot capture under `strata-open.service`'s `PrivateNetwork=true` + `RestrictAddressFamilies=AF_UNIX` sandbox (where `lvm2` udev sync may interact with netlink isolation) is not exercised by this VM and should be verified on a real LVM host; `strata-open` falls back cleanly to Tier 3/4 if `lvcreate` fails. The sandbox has no KVM, no ZFS kernel module, and no root mount/freeze privileges.

```sh
nix build -L .#checks.x86_64-linux.vm-backup-restore
```

Expected: exit status 0 with every subtest passing: tree and isolation properties (`logbias=latency` on `ds`, `logbias=throughput` on `blk`, `_clones`, full delegations), first backup full, incrementals/holds/retention (`strata:interval == 3900`), zvol source (`staleAfter` -> `21600`, no `/dev/zvol`), raw encrypted full/incremental/resumed sends, `strata-zvalidate` stream rejection, `snapshotPattern` mode, list and restore, replace (busy refusal, `home` replace + post-replace backup, incremental clone `snaps` replace + `promote` + `zfs destroy -r <old>` + post-replace backup), block file source (`strata-mountd` `dir_fd`, ZFS properties, `0400` modes, zero-TXG unchanged stat skip, incremental resync + hole punch + unaligned resize, full and `Role::RestoreOnly` `--delta` restore), raw block devices (`ext4` `FIFREEZE` + `e2fsck` + post-mutation backup #2, `vfat` `syncfs` + `BLKFLSBUF` live read + post-mutation backup #2, `blockSources` `128K` override), block `--replace` and independent-sibling block rebase, server status and non-root `strata-stale.service` textfile (`0644`) across `ds/` and `blk/`, dataset rebase and old-branch removal, privilege split, and wrong key / wrong server pin / key rotation / `Role::RestoreOnly` enforcement.

Latest result: not run yet.

## Power cuts and resume on real ZFS (datasets and block storage)

Verifies on real OpenZFS 2.4.4 under a 40 mbit `tc tbf` link (polling `zfs get used` and persisted `hashes.l1` instead of sleeps, with clean post-crash `zpool import` and zero 60s boot stall):
- **Dataset streams:** `receive_resume_token` state survives a server power cut and a client power cut mid-stream (160 MiB), the resume token advances (`tok2 != tok1`) after server cleanup, `lzc_send_resume` completes the transfer, and the restored dataset matches byte for byte.
- **Block storage:** a client power cut mid-transfer after the 256 MiB checkpoint preserves `strata:in_progress` and ephemeral `@ckpt-1` on the server; zeroing group 0 in working `hashes.l1` and snapshotting `@ckpt-2` (so stale L1 survives rollback and `destroy_ckpt_snapshots(..., keep_newest=true)` prunes `@ckpt-1`) plus corrupting block 32 in working `data` after `@ckpt-2` while zeroing group 0 and mutating block 16 on the client proves crash-resume independently executes both `lzc_rollback` to `@ckpt-2` and `rebuild_l1_from_l0()`, skips unchanged checkpointed groups, clears `strata:in_progress` and destroys all `@ckpt-*` on commit, restores `0400` modes, and restores byte for byte.

The sandbox cannot crash a kernel holding a real pool.

```sh
nix build -L .#checks.x86_64-linux.vm-crash-resume
```

Expected: exit status 0; all six subtests pass ("server power cut mid-stream leaves resumable state", "client power cut during the resumed run advances the resume token", "next run resumes and completes", "restored data matches", "block backup client power cut after checkpoint leaves strata:in_progress", and "block resume rebuilds stale hashes.l1, repairs reverted blocks, and commits intact").

Latest result: not run yet.

## Windows 11 Enterprise service, AppContainer sandbox, VSS backup, refusals, and restore (Hyper-V Gen 2)

Verifies `strata-svc.exe` and `strata.exe` (`strata-cli`) end-to-end against a reachable NixOS Strata server from a clean `Checkpoint-VM` baseline on a Windows 11 Enterprise Hyper-V Gen 2 VM via PowerShell Direct (`Invoke-Command -VMName`):
1. **Install, ACLs, DPAPI, SCM, and Event Log:** Install binaries under `C:\Program Files\Strata` (grants `ALL APPLICATION PACKAGES` / `S-1-15-2-1` RX by default; `strata.exe service install` also ensures RX for `S-1-15-2-1` on `strata-svc.exe`, or run `icacls "$bin\strata-svc.exe" /grant "*S-1-15-2-1:(RX)"` when testing outside `Program Files`). `strata.exe init` creates `C:\ProgramData\Strata` and `state` with protected DACL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` (`icacls`), wraps the Ed25519 key with `CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN`, `strata.exe service install` registers `MesaStrata` (`LocalSystem`, restart-on-failure) and Event Log source `MesaStrata`, `Start-Service MesaStrata` reaches `Running` only after config/DPAPI/admin-pipe init succeeds, `strata.exe status` responds over `\\.\pipe\strata-svc` (`SYSTEM + Administrators`, non-admin denied), and `Get-WinEvent -LogName Application -ProviderName MesaStrata` records service start/backup events.
2. **Session-0 `LocalService` AppContainer sandbox:** `dumpbin /imports strata-svc.exe` and `dumpbin /imports strata-cli.exe` on the build host list zero `user32.dll`, `gdi32.dll`, or `shell32.dll`; during an active transfer, `--net-child` runs under `NT AUTHORITY\LOCAL SERVICE` (`TokenIsAppContainer=1`, `MesaStrata.NetChild`, only `InternetClient` + `PrivateNetworkClientServer`, cwd `%SystemRoot%\System32`), fails a negative probe opening `C:\ProgramData\Strata\client.key.dpapi` / `\\.\C:`, unblocks `Session` reader/writer threads cleanly via `CancelIoEx` on drop/close without hanging, and terminates immediately when the `KILL_ON_JOB_CLOSE` Job Object closes on `Stop-Service MesaStrata` (leaving zero orphan `strata-svc.exe` processes).
3. **Zero-subprocess refusals:** `strata.exe add` immediately refuses BitLocker-encrypted volumes (both active and Win11 24H2/25H2 clear-key Auto-DE "Waiting for Activation" via WMI + raw `"-FVE-FS-"`), USB/SD/removable-MMC drives, and TCG Opal drives with locking enabled, while permitting internal VHDX SCSI/NVMe NTFS/ReFS and Dynamic-Disk (LDM) volumes (noting LDM as Volume-only).
4. **VSS, exclusions, `$BadClus`, and partition-end backup boot sector:** `strata.exe backup data` creates a `VSS_BT_COPY` (`bBackupBootableSystemState=true`, auto-recovery) shadow copy, skips/zeroes `pagefile.sys` (tolerating `ERROR_FILE_NOT_FOUND`), `swapfile.sys`, `hiberfil.sys`, VSS diff-area, volume-handle `$BadClus:$Bad`, `DumpStack.log.tmp`, `Memory.dmp`, `Windows\Memory.dmp`, `FilesNotToSnapshot`, and sub-64 KiB shared-block slices without corrupting adjacent user clusters, reads the partition-end NTFS backup boot sector via `FSCTL_ALLOW_EXTENDED_DASD_IO` at QD=32 `IoPriorityLow`, and leaves zero leaked shadow copies (`vssadmin list shadows`) on both success and mid-run `Stop-Service`.
5. **Incremental resync & `Discard` propagation:** Deleting and modifying files on the test NTFS volume followed by a second `strata.exe backup data` sends only changed 64 KiB blocks and emits `Discard` for newly unallocated/zeroed clusters.
6. **Full & `--delta` restore (including `Role::RestoreOnly`):** Restoring a snapshot both to a raw target VHDX volume (`--to E:\ --yes`, exercising `FSCTL_LOCK_VOLUME` + `FSCTL_DISMOUNT_VOLUME` and rejecting missing `--yes`, unrecognized device paths like `\\.\PhysicalDrive0`, or `--replace` under `--restore-token`) and incrementally with `--delta --yes` passes `chkdsk E: /scan` with zero errors and matches source file SHA-256 hashes (plus raw partition-end backup boot sector bytes), and file-target restores preserve NTFS sparse holes (`FSCTL_SET_SPARSE` / `FSCTL_SET_ZERO_DATA`).
7. **ReFS fallback:** Adding and backing up a ReFS-formatted test VHDX volume falls back cleanly to full-allocated capture if `FSCTL_GET_VOLUME_BITMAP` returns unsupported and restores cleanly.

The Linux dev sandbox has no Windows kernel, SCM, Session-0 AppContainer, WMI/BitLocker, VSS service, or Hyper-V Gen 2 VM.

```powershell
# Step 0 — On Windows 11 x64 build host (x64 Native Tools Command Prompt), verify zero GUI DLL imports:
foreach ($exe in @("strata-svc.exe", "strata-cli.exe")) {
    $imp = dumpbin /imports ".\target\release\$exe"
    if ($LASTEXITCODE -ne 0) { throw "dumpbin failed ($LASTEXITCODE) for $exe" }
    $bad = $imp | Select-String -Pattern "user32|gdi32|shell32"
    if ($bad) { throw "Forbidden GUI DLL import in ${exe}: $bad" }
}

# Steps 1–2 — On Hyper-V host (replace $VM, $Cred, $Server, and $ServerPubKey;
# copy MSVC-built strata-svc.exe and strata-cli.exe (as strata.exe) to C:\Program Files\Strata inside $VM first):
Checkpoint-VM -Name $VM -SnapshotName "pre-strata-m3"

function Invoke-VM([scriptblock]$Body, [object[]]$ArgumentList = @()) {
    Invoke-Command -VMName $VM -Credential $Cred -ArgumentList @($Body.ToString(), $ArgumentList) -ScriptBlock {
        param($Src, $PassedArgs)
        $ErrorActionPreference = "Stop"
        $bin = "C:\Program Files\Strata"
        function Invoke-Native([scriptblock]$Cmd, [int[]]$OkCodes = @(0)) {
            try {
                $ErrorActionPreference = "Continue"
                $global:LASTEXITCODE = 0
                $out = & $Cmd
            } finally {
                $ErrorActionPreference = "Stop"
            }
            if ($OkCodes -notcontains $LASTEXITCODE) { throw "Command failed ($LASTEXITCODE): $Cmd`n$out" }
            ($out | Out-String)
        }
        & ([scriptblock]::Create($Src)) @PassedArgs
    }
}

# Step 1: initialize protected ProgramData dir + DPAPI key, and return client pubkey:
$pub = Invoke-VM -ArgumentList @($Server, $ServerPubKey) -Body {
    param($Server, $ServerPubKey)
    # C:\Program Files\Strata grants ALL APPLICATION PACKAGES (S-1-15-2-1) RX by default;
    # if testing outside Program Files, `strata.exe service install` (or `icacls "$bin\strata-svc.exe" /grant "*S-1-15-2-1:(RX)"`) ensures RX.
    $key = (Invoke-Native { & "$bin\strata.exe" init --server $Server --server-pubkey $ServerPubKey --name win11-hv }).Trim()
    Invoke-Native { icacls C:\ProgramData\Strata } | Out-Host
    $key
}
Write-Host "Enroll client pubkey for 'win11-hv' on the NixOS server: $pub"
# On the NixOS server: add $pub to services.strata.server.clients.win11-hv.publicKeys, rebuild,
# then mint an ephemeral restore token: `strata-server restore-token win11-hv --ttl 30m`
# Set $RestoreToken = "<token>" on the Hyper-V host before running Step 2.

# Step 2: install/start service, verify refusals, NTFS + ReFS backups, negative restore guards, full/--delta restores, and clean stop/uninstall:
Invoke-VM -ArgumentList @($RestoreToken) -Body {
    param($RestoreToken)

    function Assert-NoVssShadows {
        $shadows = Invoke-Native { vssadmin list shadows }
        if ($shadows -match 'Shadow Copy ID:') { throw "Leaked VSS shadow copy:`n$shadows" }
    }

    Invoke-Native { & "$bin\strata.exe" service install } | Out-Host
    Start-Service MesaStrata
    Invoke-Native { & "$bin\strata.exe" status } | Out-Host
    Get-WinEvent -LogName Application -ProviderName MesaStrata -MaxEvents 5

    # Refusals (BitLocker/Auto-DE volume X:, USB/VHD-USB Y: must exit non-zero):
    # & "$bin\strata.exe" add bl --volume X:\ --interval 15m
    # Seed D:\ before backup #1 so deleting D:\discard-me.bin exercises real incremental Discard:
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $buf = New-Object byte[] (4MB)
    $rng.GetBytes($buf)
    [IO.File]::WriteAllBytes("D:\discard-me.bin", $buf)
    Set-Content D:\keep.txt "m3-keep"

    Invoke-Native { & "$bin\strata.exe" add data --volume D:\ --interval 15m --exclude "Temp\*" } | Out-Host
    Invoke-Native { & "$bin\strata.exe" backup data } | Out-Host
    Assert-NoVssShadows

    Remove-Item D:\discard-me.bin -Force
    Set-Content D:\mutated.txt "m3-gen2"
    $hKeep = (Get-FileHash D:\keep.txt -Algorithm SHA256).Hash
    $hMut = (Get-FileHash D:\mutated.txt -Algorithm SHA256).Hash

    Invoke-Native { & "$bin\strata.exe" backup data } | Out-Host
    Assert-NoVssShadows
    Invoke-Native { & "$bin\strata.exe" snapshots data } | Out-Host

    # Negative restore guards (missing --yes, unrecognized device path, and Role::RestoreOnly --replace must fail):
    try {
        $ErrorActionPreference = "Continue"
        & "$bin\strata.exe" restore data latest --to E:\ 2>$null; if ($LASTEXITCODE -eq 0) { throw "restore without --yes unexpectedly succeeded" }
        & "$bin\strata.exe" restore data latest --to \\.\PhysicalDrive0 --yes 2>$null; if ($LASTEXITCODE -eq 0) { throw "restore to PhysicalDrive0 unexpectedly succeeded" }
        & "$bin\strata.exe" restore data latest --to E:\ --replace --yes --restore-token $RestoreToken 2>$null; if ($LASTEXITCODE -eq 0) { throw "Role::RestoreOnly --replace unexpectedly succeeded" }
    } finally {
        $ErrorActionPreference = "Stop"
    }

    function Assert-RestoredE {
        Invoke-Native { chkdsk E: /scan } | Out-Host
        if ((Get-FileHash E:\keep.txt -Algorithm SHA256).Hash -ne $hKeep -or
            (Get-FileHash E:\mutated.txt -Algorithm SHA256).Hash -ne $hMut) {
            throw "Restored file SHA-256 mismatch on E:\"
        }
        if (Test-Path E:\discard-me.bin) { throw "Deleted file unexpectedly present on E:\" }
    }

    # Full + --delta restore onto clean target VHDX E:\:
    Invoke-Native { & "$bin\strata.exe" restore data latest --to E:\ --yes } | Out-Host
    Assert-RestoredE
    Invoke-Native { & "$bin\strata.exe" restore data latest --to E:\ --delta --yes --restore-token $RestoreToken } | Out-Host
    Assert-RestoredE

    # ReFS test VHDX R:\ fallback backup:
    Invoke-Native { & "$bin\strata.exe" add refs_data --volume R:\ --interval 1h } | Out-Host
    Invoke-Native { & "$bin\strata.exe" backup refs_data } | Out-Host
    Assert-NoVssShadows

    Stop-Service MesaStrata
    if (Get-Process strata-svc -ErrorAction SilentlyContinue) { throw "Orphan strata-svc process remained after stop" }
    Invoke-Native { & "$bin\strata.exe" service uninstall } | Out-Host
}
# Restore-VMSnapshot -VMName $VM -Name "pre-strata-m3" -Confirm:$false
```

Expected: zero `user32`/`gdi32`/`shell32` imports on `strata-svc.exe` and `strata.exe`; `C:\ProgramData\Strata` non-reparse directory owned by `SYSTEM`/`BUILTIN\Administrators` with protected ACL restricted to `SYSTEM` + `BUILTIN\Administrators`; `MesaStrata` starts/stops cleanly with Event Log entries and zero orphan `--net-child` processes; BitLocker/Auto-DE/USB/Opal volumes refused; NTFS backup + incremental `Discard` + ReFS fallback (zero LCN exclusion corruption, `FSCTL_ALLOW_EXTENDED_DASD_IO` tolerated) succeed with zero leaked VSS shadows; negative restore guards reject missing `--yes`, `\\.\PhysicalDrive0`, and `Role::RestoreOnly --replace`; full and `--delta` restores pass `chkdsk E: /scan` and match file SHA-256 + backup boot sector bytes.

Latest result: not run yet.

## Milestone 4 — `strata-drv` WDK Build, Static Analysis & Hyper-V Gen 2 Kernel Verification

Verifies the hardened C KMDF 1.33+ Volume `UpperFilter` (`drivers/strata-drv`, `strata_drv.sys`) and its end-to-end integration with `strata-svc` (`KernelCbtTracker`, sparse incremental CBT upload, restore suppression/baseline reset, `strata.exe driver status`) on Windows 11 Enterprise x64 with WDK `10.0.26100+` and a checkpointed Hyper-V Gen 2 VM:

1. **WDK build & static analysis gates:** Release|x64 build with `/W4 /WX /KERNEL /guard:cf /Qspectre /CETCOMPAT /INTEGRITYCHECK`, MSVC `/analyze` (PREfast, 0 warnings), Static Driver Verifier (`msbuild /t:sdv /p:Inputs="/check:*"`), CodeQL Windows Driver recommended query suite (`windows_driver_recommended.qls`), and Desktop primitive INF validation (`infverif /v /d strata_drv.inf`).
2. **External signing (owner-managed):** `strata_drv.vcxproj` leaves `<SignMode>Off</SignMode>`. Before installing in a test-signing Hyper-V Gen 2 VM (Secure Boot off, `bcdedit /set testsigning on`) or production WHQL/Attestation deployment, sign `strata_drv.sys` and `strata_drv.cat` externally with an owner-managed certificate (`signtool sign /fd sha256 ...`).
3. **Checkpoint, `kdnet` WinDbg, Driver Verifier & safe install order:** Snapshot the VM (`Checkpoint-VM`) before loading the boot-start storage filter, attach `kdnet` WinDbg, install via `pnputil /add-driver ... /install`, enable WDF Verifier (`Wdf\VerifierOn`) and Driver Verifier Code Integrity (`verifier /flags 0x02000000 /driver strata_drv.sys`), verify `Volume\UpperFilters` lists `volsnap` strictly **before** `strata_drv` before rebooting, reboot, and confirm `strata.exe driver status` reports `state: tracking`, `BootStrikeCount: 0` (after `MesaStrata` check-in), and `fsutil bypassio state C:` shows read BypassIO remains enabled.
4. **Functional E2E kernel CBT tests (Hyper-V Gen 2):**
   - **Baseline + incremental CBT + restore:** First `strata.exe backup data` runs `mode=resync` and establishes the CBT epoch baseline; writing 10 MiB across 2 files followed by a second `strata.exe backup data` runs `mode=cbt` with `blocks_sent` reflecting only dirty blocks (~160–200 blocks), restores cleanly to target VHDX `E:\` (exercising `STRATA_ACK_SUPPRESS_START` -> `STRATA_ACK_RESET_BASELINE` before unlock), passes `chkdsk E: /scan`, and matches file SHA-256 hashes byte-for-byte.
   - **Concurrent heavy write stress:** Parallel writes (`diskspd` or multi-job PowerShell writers) across `D:\` during VSS `DoSnapshotSet` + incremental CBT backup produce a clean restore with zero missed writes across the `IOCTL_VOLSNAP_FLUSH_AND_HOLD_WRITES` dual-mark barrier.
   - **TRIM / `Discard` propagation:** Deleting a multi-MiB file and running `Optimize-Volume -DriveLetter D -ReTrim` followed by `strata.exe backup data` runs `mode=cbt` with `blocks_discarded > 0` and zero shadow reads for unallocated clusters.
   - **Live volume extend:** Ensuring ≥256 MiB unallocated space after `D:\` (via host `Resize-VHD` + guest `Update-Disk`) and extending `D:\` online (`Resize-Partition`) reallocates the `NonPagedNx` bitmap via `StrataResizeWorkItem` with zero BSOD/Verifier hits and triggers an automatic self-healing `mode=resync` capturing the grown region; the next backup returns to `mode=cbt`.
   - **Cold reboot (Model 1A):** Rebooting rotates `BootId` and sets `RESYNC_REQUIRED`; the first post-boot backup runs `mode=resync`, and the second post-boot backup runs `mode=cbt`.
   - **3-strike fail-open boot guard & `DisableTracking` kill switch:** Stopping `MesaStrata` (`Set-Service MesaStrata -StartupType Disabled`) and rebooting 3 times without `IOCTL_STRATA_CHECKIN` trips `STRATA_DRV_FLAG_PASSTHROUGH | STRATA_DRV_FLAG_STRIKE_TRIPPED` cleanly on the 4th boot without stalling boot; re-enabling and starting `MesaStrata` resets `BootStrikeCount` to `0` so the following reboot resumes `tracking`. Setting `Parameters\DisableTracking = 1` (`REG_DWORD`) forces passthrough on next boot (`DISABLED_REG`), and clearing it to `0` restores `state: tracking` on the next boot.
5. **Safe uninstall order:** Remove `strata_drv` from `Volume\UpperFilters` **first** (leaving `volsnap` intact), verify removal, reboot so `strata_drv.sys` detaches cleanly, then delete the service (`sc.exe delete strata_drv`) and remove the staged package (`pnputil /delete-driver <oemXX.inf>`).

The Linux dev sandbox has no Windows WDK/MSVC toolchain, SDV/CodeQL driver rules, Windows kernel, Driver Verifier, or Hyper-V Gen 2 VM.

```powershell
# Part A — On Windows 11 x64 build host (x64 Native Tools Command Prompt in drivers\strata-drv):
msbuild strata_drv.vcxproj /p:Configuration=Release /p:Platform=x64 /p:RunCodeAnalysis=true
infverif /v /d strata_drv.inf
msbuild strata_drv.vcxproj /t:sdv /p:Inputs="/check:*" /p:Configuration=Release /p:Platform=x64
codeql database create strata_drv_db --language=cpp --command="msbuild strata_drv.vcxproj /t:Rebuild /p:Configuration=Release /p:Platform=x64 /p:RunCodeAnalysis=false"
codeql database analyze strata_drv_db windows_driver_recommended.qls --format=sarif-latest --output=strata_drv.sarif
# External signing (owner-managed test/WHQL cert):
# signtool sign /fd sha256 /f <cert.pfx> /p <password> x64\Release\strata_drv\strata_drv.sys
# signtool sign /fd sha256 /f <cert.pfx> /p <password> x64\Release\strata_drv\strata_drv.cat

# Part B — On Hyper-V host (assumes pre-configured M3 VM $VM with $Cred, D:\ NTFS source 'data', E:\ target):
Checkpoint-VM -Name $VM -SnapshotName "pre-strata-m4"

function Invoke-VM([scriptblock]$Body, [object[]]$ArgumentList = @()) {
    Invoke-Command -VMName $VM -Credential $Cred -ArgumentList @($Body.ToString(), $ArgumentList) -ScriptBlock {
        param($Src, $PassedArgs)
        $ErrorActionPreference = "Stop"
        $bin = "C:\Program Files\Strata"
        function Invoke-Native([scriptblock]$Cmd, [int[]]$OkCodes = @(0)) {
            try {
                $ErrorActionPreference = "Continue"
                $global:LASTEXITCODE = 0
                $out = & $Cmd
            } finally {
                $ErrorActionPreference = "Stop"
            }
            if ($OkCodes -notcontains $LASTEXITCODE) { throw "Command failed ($LASTEXITCODE): $Cmd`n$out" }
            ($out | Out-String)
        }
        & ([scriptblock]::Create($Src)) @PassedArgs
    }
}

function Restart-StrataVM([int]$TimeoutSec = 180) {
    $marker = [guid]::NewGuid().ToString('N')
    Invoke-Command -VMName $VM -Credential $Cred -ArgumentList $marker -ErrorAction Stop -ScriptBlock {
        param($M)
        $sw = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE', $true)
        if (-not $sw) { throw "Failed to open HKLM:\SOFTWARE" }
        try {
            $k = $sw.CreateSubKey("StrataReboot_$M", $true, [Microsoft.Win32.RegistryOptions]::Volatile)
            if (-not $k) { throw "Failed to create volatile reboot marker HKLM:\SOFTWARE\StrataReboot_$M" }
            $k.Close()
        } finally {
            $sw.Close()
        }
    }
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    Restart-VM -Name $VM -Force
    Wait-VM -Name $VM -For Heartbeat -Timeout $TimeoutSec
    while ((Get-Date) -lt $deadline) {
        try {
            $ready = Invoke-Command -VMName $VM -Credential $Cred -ArgumentList $marker -ErrorAction Stop -ScriptBlock {
                param($M)
                if (Test-Path "HKLM:\SOFTWARE\StrataReboot_$M") { return $false }
                $svc = Get-Service MesaStrata -ErrorAction SilentlyContinue
                if ($svc -and $svc.StartType -eq 'Automatic') { return ($svc.Status -eq 'Running') }
                $true
            }
            if ($ready) { return }
        } catch {}
        Start-Sleep -Seconds 2
    }
    throw "Timed out waiting for VM '$VM' to finish rebooting"
}

# B1. Enable kdnet (configure host IP/port/key), stage & install driver, enable WDF Verifier + Driver Verifier:
Invoke-VM {
    # bcdedit /debug on; bcdedit /dbgsettings net hostip:<HOST_IP> port:50000 key:<KEY>
    Invoke-Native { pnputil /add-driver 'C:\StrataDrv\strata_drv.inf' /install } -OkCodes @(0, 3010) | Out-Host
    New-Item -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\strata_drv\Parameters\Wdf' -Force | Out-Null
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\strata_drv\Parameters\Wdf' -Name VerifierOn -Type DWord -Value 1
    Invoke-Native { verifier /flags 0x02000000 /driver strata_drv.sys } -OkCodes @(0, 2) | Out-Host

    $filters = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{71A27CDD-812A-11D0-BEC7-08002BE2092F}').UpperFilters
    Write-Host "UpperFilters: $($filters -join ', ')"
    $vIdx = [Array]::IndexOf($filters, 'volsnap')
    $sIdx = [Array]::IndexOf($filters, 'strata_drv')
    if ($vIdx -lt 0 -or $sIdx -le $vIdx) { throw "Invalid UpperFilters ordering: $($filters -join ', ')" }
}
Restart-StrataVM

# B2. Verify tracking, BootStrikeCount == 0, read BypassIO, baseline + incremental CBT + concurrent stress + TRIM + resize:
Invoke-VM {
    $drv = Invoke-Native { & "$bin\strata.exe" driver status }; Write-Host $drv
    if ($drv -notmatch 'state:\s+tracking' -or $drv -notmatch 'BootStrikeCount:\s+0') {
        throw "Unexpected driver status after check-in: $drv"
    }
    Invoke-Native { fsutil bypassio state C: } | Out-Host

    # 1. Baseline (resync) -> write 10 MiB to 2 files -> incremental (cbt) -> restore & verify:
    $b1 = Invoke-Native { & "$bin\strata.exe" backup data }; Write-Host $b1
    if ($b1 -notmatch 'mode=resync') { throw "Expected baseline resync: $b1" }
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $buf = New-Object byte[] (5MB)
    $rng.GetBytes($buf); [IO.File]::WriteAllBytes("D:\cbt_a.bin", $buf)
    $rng.GetBytes($buf); [IO.File]::WriteAllBytes("D:\cbt_b.bin", $buf)
    $hA = (Get-FileHash D:\cbt_a.bin -Algorithm SHA256).Hash
    $hB = (Get-FileHash D:\cbt_b.bin -Algorithm SHA256).Hash

    $b2 = Invoke-Native { & "$bin\strata.exe" backup data }; Write-Host $b2
    if ($b2 -notmatch 'mode=cbt' -or $b2 -notmatch 'blocks_sent=(\d+)' -or [int]$Matches[1] -gt 512) {
        throw "Expected sparse incremental CBT backup: $b2"
    }
    Invoke-Native { & "$bin\strata.exe" restore data latest --to E:\ --yes } | Out-Host
    Invoke-Native { chkdsk E: /scan } | Out-Host
    if ((Get-FileHash E:\cbt_a.bin -Algorithm SHA256).Hash -ne $hA -or
        (Get-FileHash E:\cbt_b.bin -Algorithm SHA256).Hash -ne $hB) {
        throw "Restored CBT file hash mismatch"
    }

    # 2. Concurrent heavy write stress during VSS + incremental CBT backup:
    $writer = Start-Job -ScriptBlock {
        $data = New-Object byte[] (256KB)
        for ($i = 0; $i -lt 400; $i++) {
            $data[0] = [byte]($i % 251)
            [IO.File]::WriteAllBytes("D:\stress_$($i % 8).bin", $data)
        }
    }
    $b3 = Invoke-Native { & "$bin\strata.exe" backup data }; Write-Host $b3
    Wait-Job $writer | Receive-Job | Out-Null; Remove-Job $writer
    if ($b3 -notmatch 'mode=cbt') { throw "Expected CBT during concurrent stress: $b3" }
    # Follow-up quiet CBT backup captures all remaining post-snapshot stress writes cleanly:
    $b4 = Invoke-Native { & "$bin\strata.exe" backup data }; Write-Host $b4
    if ($b4 -notmatch 'mode=cbt') { throw "Expected CBT after stress: $b4" }
    Invoke-Native { & "$bin\strata.exe" restore data latest --to E:\ --yes } | Out-Host
    Invoke-Native { chkdsk E: /scan } | Out-Host
    0..7 | ForEach-Object {
        if ((Get-FileHash "E:\stress_$_.bin" -Algorithm SHA256).Hash -ne (Get-FileHash "D:\stress_$_.bin" -Algorithm SHA256).Hash) {
            throw "Stress file $_ mismatch after restore"
        }
    }

    # 3. Delete + TRIM -> incremental CBT Discard propagation:
    Remove-Item D:\cbt_a.bin, D:\cbt_b.bin -Force
    Optimize-Volume -DriveLetter D -ReTrim -Verbose
    $b5 = Invoke-Native { & "$bin\strata.exe" backup data }; Write-Host $b5
    if ($b5 -notmatch 'mode=cbt' -or $b5 -notmatch 'blocks_discarded=(\d+)' -or [int]$Matches[1] -le 0) {
        throw "Expected CBT Discard propagation after TRIM: $b5"
    }

    # 4. Live volume extend -> bitmap realloc + self-healing resync -> return to CBT:
    # Requires >= 256 MiB unallocated space after D:\ on its VHDX (grow online on the Hyper-V host via
    # `Resize-VHD -Path <D-vhdx> -SizeBytes ((Get-VHD <D-vhdx>).Size + 512MB)` beforehand if needed):
    $part = Get-Partition -DriveLetter D
    Update-Disk -Number $part.DiskNumber
    $targetSize = $part.Size + 256MB
    $maxSize = (Get-PartitionSupportedSize -DriveLetter D).SizeMax
    if ($maxSize -lt $targetSize) {
        throw "D:\ needs >= 256 MiB unallocated space to test live extend (SizeMax=$maxSize, need=$targetSize); run Resize-VHD on the host first."
    }
    Resize-Partition -DriveLetter D -Size $targetSize
    $b6 = Invoke-Native { & "$bin\strata.exe" backup data }; Write-Host $b6
    if ($b6 -notmatch 'mode=resync') { throw "Expected self-healing resync after live extend: $b6" }
    $b7 = Invoke-Native { & "$bin\strata.exe" backup data }; Write-Host $b7
    if ($b7 -notmatch 'mode=cbt') { throw "Expected return to CBT after resize resync: $b7" }
}

# B3. Cold reboot (Model 1A) -> BootId rotation forces resync, next backup returns to CBT:
Restart-StrataVM
Invoke-VM {
    $b8 = Invoke-Native { & "$bin\strata.exe" backup data }; Write-Host $b8
    if ($b8 -notmatch 'mode=resync') { throw "Expected post-reboot Model 1A resync: $b8" }
    $b9 = Invoke-Native { & "$bin\strata.exe" backup data }; Write-Host $b9
    if ($b9 -notmatch 'mode=cbt') { throw "Expected CBT on 2nd post-reboot backup: $b9" }
}

# B4. 3-strike fail-open guard + DisableTracking kill switch:
Invoke-VM {
    Stop-Service MesaStrata; Set-Service MesaStrata -StartupType Disabled
}
1..4 | ForEach-Object { Restart-StrataVM }
Invoke-VM {
    $drv = Invoke-Native { & "$bin\strata.exe" driver status }; Write-Host $drv
    if ($drv -notmatch 'state:\s+passthrough' -or $drv -notmatch 'STRIKE_TRIPPED') {
        throw "Expected 3-strike passthrough mode: $drv"
    }
    Set-Service MesaStrata -StartupType Automatic; Start-Service MesaStrata
    # Also test DisableTracking = 1 kill switch on next boot:
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\strata_drv\Parameters' -Name DisableTracking -Type DWord -Value 1
}
Restart-StrataVM
Invoke-VM {
    $drv = Invoke-Native { & "$bin\strata.exe" driver status }; Write-Host $drv
    if ($drv -notmatch 'state:\s+passthrough' -or $drv -notmatch 'DISABLED_REG') {
        throw "Expected DisableTracking passthrough: $drv"
    }
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\strata_drv\Parameters' -Name DisableTracking -Type DWord -Value 0
}
Restart-StrataVM
Invoke-VM {
    $drv = Invoke-Native { & "$bin\strata.exe" driver status }; Write-Host $drv
    if ($drv -notmatch 'state:\s+tracking') {
        throw "Expected tracking state after clearing DisableTracking=0: $drv"
    }
}

# B5. Safe uninstall (strict order: remove from UpperFilters FIRST, verify, reboot, then delete service & package):
Invoke-VM {
    $path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{71A27CDD-812A-11D0-BEC7-08002BE2092F}'
    $filters = (Get-ItemProperty $path).UpperFilters | Where-Object { $_ -ne 'strata_drv' }
    Set-ItemProperty $path -Name UpperFilters -Value ([string[]]$filters)
    $after = (Get-ItemProperty $path).UpperFilters
    if (($after -contains 'strata_drv') -or -not ($after -contains 'volsnap')) {
        throw "Unsafe UpperFilters state before uninstall: $($after -join ', ')"
    }
    Invoke-Native { verifier /reset } -OkCodes @(0, 2) | Out-Host
}
Restart-StrataVM
Invoke-VM {
    Invoke-Native { sc.exe delete strata_drv } | Out-Host
    $drivers = Invoke-Native { pnputil /enum-drivers }
    if ($drivers -match 'Published Name\s*:\s*(oem\d+\.inf)\r?\n\s*Original Name\s*:\s*strata_drv\.inf') {
        Invoke-Native { pnputil /delete-driver $Matches[1] } -OkCodes @(0, 3010) | Out-Host
    }
}
# Restore-VMSnapshot -VMName $VM -Name "pre-strata-m4" -Confirm:$false
```

Expected: zero `/analyze`, SDV, CodeQL, and `infverif` errors; zero Driver Verifier / WDF Verifier / `kdnet` bugchecks across install, CBT incrementals, concurrent write stress, TRIM discard, live volume extend, cold reboot, 3-strike passthrough, `DisableTracking` kill switch, and safe uninstall; `Volume\UpperFilters` lists `volsnap` before `strata_drv`; read BypassIO remains enabled on `C:`; baseline/post-resize/post-reboot backups self-heal in `mode=resync` and immediately transition to sparse `mode=cbt` with exact restored file hashes and zero `chkdsk` errors.

Latest result: not run yet.

## Milestone 5 — Real-OpenZFS Multi-Dataset Disk Sources (Server)

Verifies the server-side `SourceKind::Disk` multi-dataset storage path (`<client>/blk/<disk>` with `strata:kind=disk`, `layout.json`, and `<client>/blk/<disk>/<part>` child datasets) on real OpenZFS 2.4.4, which the sandbox cannot execute (no real ZFS kernel module or host-namespace `strata-mountd`):

1. **`strata-mountd` depth-2 `BlockPart` mount ordering:** Mounting `<pool>/strata/<client>/blk/<member>/<part>` succeeds only after `<member>` is already mounted (`ZFS_SUPER_MAGIC` and `st_dev != blk_parent_st_dev`), sets `mountpoint=/var/lib/strata/blk/<client>/<member>/<part>`, and returns a verified `dir_fd` over `SCM_RIGHTS` without granting `strata-zfsd` direct filesystem access to `/var/lib/strata/blk`.
2. **Atomic multi-dataset TXG commit & prune (`libzfs_core`):** `Commit` creates `[<disk>@S, <disk>/<part_0>@S, ...]` in a single `lzc_snapshot` TXG with `0400` modes on `layout.json` and partition files; `finalize_head` mirrors `strata-base` holds across parent and all snapshotted child partitions; retention calls `lzc_destroy_snaps` once with zero partial retry so an active RO restore clone on any `<disk>/<part>@S` keeps `<disk>@S` and every sibling partition snapshot intact, and once released destroys all snapshots in the generation plus any 0-snapshot removed-partition child datasets.
3. **Child-first unmount ordering:** Crash-resume rollback, `DiscardResume`/`Abort`, independent-sibling `<disk>.g<N>` rebase + abandoned-sibling pruning, and `strata-server forget <client>/<disk>` unmount all child partition datasets strictly before the parent `<disk>` dataset with zero `EBUSY` failures.

Latest result: not run yet.

## Milestone 5 — Shared Disk Engine (`strata-disk` WinRE & Linux Raw Disks)

Verifies real hardware/VHDX behavior in `crates/strata-disk` that the dev sandbox cannot execute (no Windows kernel/WinRE environment, no physical/VHDX disks, and no root `O_EXCL`/`BLKDISCARD`/`BLKRRPART` block-device privileges):

1. **WinRE DLL hygiene & disk probing (`strata_disk::win`):** On Windows 11 Setup USB / WinRE (and Hyper-V Gen 2 VMs), `enumerate_physical_disks`, `detect_boot_disk_numbers` (covering `GetSystemWindowsDirectoryW`, `PEBootRamdiskSourceDrive`, and `current_exe()`), `enumerate_volumes_on_disk`, and `probe_disk_layout` (basic GPT/MBR + dynamic system disk plain-GPT synthesis) run with imports restricted strictly to `kernel32.dll` and `advapi32.dll` (zero COM/WMI/GUI DLLs).
2. **Windows raw-disk restore & non-mutating post-restore (`WinRawDiskBackend` + `post_restore`):** Refuses live OS and WinRE boot media, locks/dismounts existing volumes, wipes primary/backup GPT and releases partition handles before streaming, exercises `DeviceDsmAction_Trim` with aligned-zero fallback, writes fresh-GUID GPT/MBR + `IOCTL_DISK_UPDATE_PROPERTIES`, polls restored volumes strictly by `(target_disk_number, starting_offset)`, clears `MountedDevices` in the restored offline `SYSTEM` hive via `RegLoadKeyW`/`RegUnLoadKeyW`, and runs native `bcdboot.exe` without touching any co-attached original disk.
3. **Linux raw block-device restore (`LinuxRawDiskBackend`):** Refuses mounted/boot disks via `/sys/block` + `/proc/self/mountinfo` and `O_RDWR | O_EXCL`, exercises `BLKDISCARD` with `BLKZEROOUT`/zero-write fallback, and reloads partitions cleanly via `BLKRRPART` (`0x125f`) on a real secondary block device (e.g., NixOS live ISO fallback).

Latest result: not run yet.

## Milestone 5 — Windows Service Disk Sources, Multi-Volume VSS+CBT & Offline Restore (`strata-svc`)

Verifies Windows-specific disk-source admission, multi-volume VSS + kernel CBT coordination, and offline physical-disk restore behavior on a Windows 11 Enterprise Hyper-V Gen 2 VM (which the Linux dev sandbox cannot execute):

1. **Disk source setup & whole-disk refusals (`strata add --disk` / `refusals::check_disk`):** `strata add sysdisk --disk system --interval 15m` resolves the live Windows system disk, runs bus-type (`USB`/`SD`/`MMC`/`1394`/`ATAPI`), TCG Opal, non-system Dynamic Disk, per-volume BitLocker WMI, and per-partition raw `-FVE-FS-` boot-sector refusals, deduplicates by resolved physical disk number across selector styles (`system`, `guid:...`, `drive:0`), and displays `disk:system` in `strata status` plus per-partition CBT rows in `strata driver status`.
2. **Atomic multi-volume VSS + multi-volume CBT (`VssSnapshot::create_set` + `KernelCbtTracker`):** First backup of a multi-partition Windows 11 system disk (ESP + MSR + NTFS `C:` + hidden WinRE + optional secondary NTFS partition) arms all NTFS/ReFS volumes on one `KernelCbtClient`, runs one `StartSnapshotSet`/`PrepareForBackup`/`DoSnapshotSet` (tolerating optional WinRE `AddToSnapshotSet` fallback to `FSCTL_LOCK_VOLUME` + `resync()`), freezes all snapshotted epochs atomically, reads ESP/MSR/WinRE via locked-volume or aligned raw-disk fallback, commits atomically, and persists per-partition cursors + `lastBootId` in `schedule.json`; the second backup uploads NTFS/ReFS partitions via `mode=cbt` with exclusions/TRIM and survives a mid-transfer abort via `ABORT_MERGE` epoch continuity.
3. **Offline disk restore, single-partition extraction & `--verify` (`strata restore`):** Restoring a `Disk` source to a blank secondary VHDX (`--to \\.\PhysicalDrive1 --yes --verify`) enforces strict `SourceKind` matching (refusing `Block` -> `PhysicalDriveN` and `Disk` -> file without `--partition`), writes fresh GUIDs + GPT/MBR + offline `MountedDevices` clear + `bcdboot.exe`, boots cleanly as a standalone Gen 2 Hyper-V VM, supports `--delta --verify`, and extracts a single partition via `--partition p3_os --to E:\ --verify` (or `--to part.img`).

Latest result: not run yet.

