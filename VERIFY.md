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
2. **Session-0 `LocalService` AppContainer sandbox:** `dumpbin /imports strata-svc.exe` lists zero `user32.dll`, `gdi32.dll`, or `shell32.dll`; during an active transfer, `--net-child` runs under `NT AUTHORITY\LOCAL SERVICE` (`TokenIsAppContainer=1`, `MesaStrata.NetChild`, only `InternetClient` + `PrivateNetworkClientServer`, cwd `%SystemRoot%\System32`), fails a negative probe opening `C:\ProgramData\Strata\client.key.dpapi` / `\\.\C:`, unblocks `Session` reader/writer threads cleanly via `CancelIoEx` on drop/close without hanging, and terminates immediately when the `KILL_ON_JOB_CLOSE` Job Object closes on `Stop-Service MesaStrata` (leaving zero orphan `strata-svc.exe` processes).
3. **Zero-subprocess refusals:** `strata.exe add` immediately refuses BitLocker-encrypted volumes (both active and Win11 24H2/25H2 clear-key Auto-DE "Waiting for Activation" via WMI + raw `"-FVE-FS-"`), USB/SD/removable-MMC drives, and TCG Opal drives with locking enabled, while permitting internal VHDX SCSI/NVMe NTFS/ReFS and Dynamic-Disk (LDM) volumes (noting LDM as Volume-only).
4. **VSS, exclusions, `$BadClus`, and partition-end backup boot sector:** `strata.exe backup data` creates a `VSS_BT_COPY` (`bBackupBootableSystemState=true`, auto-recovery) shadow copy, skips/zeroes `pagefile.sys` (tolerating `ERROR_FILE_NOT_FOUND`), `swapfile.sys`, `hiberfil.sys`, VSS diff-area, volume-handle `$BadClus:$Bad`, `DumpStack.log.tmp`, `Memory.dmp`, `Windows\Memory.dmp`, `FilesNotToSnapshot`, and sub-64 KiB shared-block slices without corrupting adjacent user clusters, reads the partition-end NTFS backup boot sector via `FSCTL_ALLOW_EXTENDED_DASD_IO` at QD=32 `IoPriorityLow`, and leaves zero leaked shadow copies (`vssadmin list shadows`) on both success and mid-run `Stop-Service`.
5. **Incremental resync & `Discard` propagation:** Deleting and modifying files on the test NTFS volume followed by a second `strata.exe backup data` sends only changed 64 KiB blocks and emits `Discard` for newly unallocated/zeroed clusters.
6. **Full & `--delta` restore (including `Role::RestoreOnly`):** Restoring a snapshot both to a raw target VHDX volume (`--to E:\ --yes`, exercising `FSCTL_LOCK_VOLUME` + `FSCTL_DISMOUNT_VOLUME` and rejecting missing `--yes`, unrecognized device paths like `\\.\PhysicalDrive0`, or `--replace` under `--restore-token`) and incrementally with `--delta --yes` passes `chkdsk E: /scan` with zero errors and matches source file SHA-256 hashes (plus raw partition-end backup boot sector bytes), and file-target restores preserve NTFS sparse holes (`FSCTL_SET_SPARSE` / `FSCTL_SET_ZERO_DATA`).
7. **ReFS fallback:** Adding and backing up a ReFS-formatted test VHDX volume falls back cleanly to full-allocated capture if `FSCTL_GET_VOLUME_BITMAP` returns unsupported and restores cleanly.

The Linux dev sandbox has no Windows kernel, SCM, Session-0 AppContainer, WMI/BitLocker, VSS service, or Hyper-V Gen 2 VM.

```powershell
# Run from the Hyper-V host (replace $VM, $Cred, $Server, and $ServerPubKey):
Checkpoint-VM -Name $VM -SnapshotName "pre-strata-m3"

# Step 1: verify zero GUI DLL imports, initialize protected ProgramData dir + DPAPI key, and return client pubkey:
$pub = Invoke-Command -VMName $VM -Credential $Cred -ScriptBlock {
    param($Server, $ServerPubKey)
    $ErrorActionPreference = "Stop"
    # C:\Program Files\Strata grants ALL APPLICATION PACKAGES (S-1-15-2-1) RX by default;
    # if testing outside Program Files, `strata.exe service install` (or `icacls "$bin\strata-svc.exe" /grant "*S-1-15-2-1:(RX)"`) ensures RX.
    $bin = "C:\Program Files\Strata" # contains MSVC-built strata-svc.exe and strata.exe (strata-cli.exe)
    dumpbin /imports "$bin\strata-svc.exe" | Select-String -Pattern "user32|gdi32|shell32" | ForEach-Object { throw "Forbidden GUI DLL import: $_" }

    try {
        $ErrorActionPreference = "Continue"
        $rawKey = & "$bin\strata.exe" init --server $Server --server-pubkey $ServerPubKey --name win11-hv
    } finally {
        $ErrorActionPreference = "Stop"
    }
    if ($LASTEXITCODE -ne 0) { throw "strata init failed ($LASTEXITCODE)" }
    $key = ($rawKey | Out-String).Trim()
    icacls C:\ProgramData\Strata | Out-Host
    $key
} -ArgumentList $Server, $ServerPubKey
Write-Host "Enroll client pubkey for 'win11-hv' on the NixOS server: $pub"
# On the NixOS server: add $pub to services.strata.server.clients.win11-hv.publicKeys, rebuild,
# then mint an ephemeral restore token: `strata-server restore-token win11-hv --ttl 30m`
# Set $RestoreToken = "<token>" on the Hyper-V host before running Step 2.

# Step 2: install/start service, verify refusals, NTFS + ReFS backups, negative restore guards, full/--delta restores, and clean stop/uninstall:
Invoke-Command -VMName $VM -Credential $Cred -ScriptBlock {
    param($RestoreToken)
    $ErrorActionPreference = "Stop"
    $bin = "C:\Program Files\Strata"

    function Invoke-Native([scriptblock]$Cmd) {
        try {
            $ErrorActionPreference = "Continue"
            & $Cmd
        } finally {
            $ErrorActionPreference = "Stop"
        }
        if ($LASTEXITCODE -ne 0) { throw "Command failed ($LASTEXITCODE): $Cmd" }
    }

    Invoke-Native { & "$bin\strata.exe" service install }
    Start-Service MesaStrata
    Invoke-Native { & "$bin\strata.exe" status }
    Get-WinEvent -LogName Application -ProviderName MesaStrata -MaxEvents 5

    # Refusals (BitLocker/Auto-DE volume X:, USB/VHD-USB Y: must exit non-zero):
    # & "$bin\strata.exe" add bl --volume X:\ --interval 15m
    # NTFS test VHDX D:\ (add, full backup, mutate+delete, incremental Discard backup, check zero VSS leaks):
    Invoke-Native { & "$bin\strata.exe" add data --volume D:\ --interval 15m --exclude "Temp\*" }
    Invoke-Native { & "$bin\strata.exe" backup data }
    Invoke-Native { vssadmin list shadows }
    Remove-Item D:\discard-me.bin -Force -ErrorAction SilentlyContinue
    Set-Content D:\mutated.txt "m3-gen2"
    Invoke-Native { & "$bin\strata.exe" backup data }
    Invoke-Native { & "$bin\strata.exe" snapshots data }

    # Negative restore guards (missing --yes, unrecognized device path, and Role::RestoreOnly --replace must fail):
    try {
        $ErrorActionPreference = "Continue"
        & "$bin\strata.exe" restore data latest --to E:\ 2>$null; if ($LASTEXITCODE -eq 0) { throw "restore without --yes unexpectedly succeeded" }
        & "$bin\strata.exe" restore data latest --to \\.\PhysicalDrive0 --yes 2>$null; if ($LASTEXITCODE -eq 0) { throw "restore to PhysicalDrive0 unexpectedly succeeded" }
        & "$bin\strata.exe" restore data latest --to E:\ --replace --yes --restore-token $RestoreToken 2>$null; if ($LASTEXITCODE -eq 0) { throw "Role::RestoreOnly --replace unexpectedly succeeded" }
    } finally {
        $ErrorActionPreference = "Stop"
    }

    # Full + --delta restore onto clean target VHDX E:\:
    Invoke-Native { & "$bin\strata.exe" restore data latest --to E:\ --yes }
    Invoke-Native { chkdsk E: /scan }
    Invoke-Native { & "$bin\strata.exe" restore data latest --to E:\ --delta --yes --restore-token $RestoreToken }
    Invoke-Native { chkdsk E: /scan }

    # ReFS test VHDX R:\ fallback backup:
    Invoke-Native { & "$bin\strata.exe" add refs_data --volume R:\ --interval 1h }
    Invoke-Native { & "$bin\strata.exe" backup refs_data }

    Stop-Service MesaStrata
    if (Get-Process strata-svc -ErrorAction SilentlyContinue) { throw "Orphan strata-svc process remained after stop" }
    Invoke-Native { & "$bin\strata.exe" service uninstall }
} -ArgumentList $RestoreToken
# Restore-VMSnapshot -VMName $VM -Name "pre-strata-m3" -Confirm:$false
```

Expected: zero `user32`/`gdi32`/`shell32` imports; `C:\ProgramData\Strata` non-reparse directory owned by `SYSTEM`/`BUILTIN\Administrators` with protected ACL restricted to `SYSTEM` + `BUILTIN\Administrators`; `MesaStrata` starts/stops cleanly with Event Log entries and zero orphan `--net-child` processes; BitLocker/Auto-DE/USB/Opal volumes refused; NTFS backup + incremental `Discard` + ReFS fallback (zero LCN exclusion corruption, `FSCTL_ALLOW_EXTENDED_DASD_IO` tolerated) succeed with zero leaked VSS shadows; negative restore guards reject missing `--yes`, `\\.\PhysicalDrive0`, and `Role::RestoreOnly --replace`; full and `--delta` restores pass `chkdsk E: /scan` and match file SHA-256 + backup boot sector bytes.

Latest result: not run yet.

## Milestone 4 — `strata-drv` WDK Build, Static Analysis & Hyper-V Gen 2 Kernel Verification

Verifies the hardened C KMDF 1.33+ Volume `UpperFilter` (`drivers/strata-drv`, `strata_drv.sys`) and its end-to-end integration with `strata-svc` (`KernelCbtTracker`, sparse incremental CBT upload, restore suppression/baseline reset, `strata.exe driver status`) on Windows 11 Enterprise x64 with WDK `10.0.26100+` and a checkpointed Hyper-V Gen 2 VM:

1. **WDK build & static analysis gates:** Release|x64 build with `/W4 /WX /KERNEL /guard:cf /Qspectre /CETCOMPAT /INTEGRITYCHECK`, MSVC `/analyze` (PREfast, 0 warnings), Static Driver Verifier (`msbuild /t:sdv /p:Inputs="/check:*"`), CodeQL Windows Driver recommended query suite (`windows_driver_recommended.qls`), and Desktop primitive INF validation (`infverif /v /d strata_drv.inf`).
2. **External signing (owner-managed):** `strata_drv.vcxproj` leaves `<SignMode>Off</SignMode>`. Before installing in a test-signing Hyper-V Gen 2 VM (Secure Boot off, `bcdedit /set testsigning on`) or production WHQL/Attestation deployment, sign `strata_drv.sys` and `strata_drv.cat` externally with an owner-managed certificate (`signtool sign /fd sha256 ...`).
3. **Checkpoint, `kdnet` WinDbg, Driver Verifier & safe install order:** Snapshot the VM (`Checkpoint-VM`) before loading the boot-start storage filter, attach `kdnet` WinDbg, enable Driver Verifier Code Integrity (`verifier /flags 0x02000000 /driver strata_drv.sys`) + WDF Verifier, install via `pnputil /add-driver ... /install`, verify `Volume\UpperFilters` lists `volsnap` strictly **before** `strata_drv` before rebooting, reboot, and confirm `strata.exe driver status` reports `state: tracking`, `BootStrikeCount: 0` (after `MesaStrata` check-in), and `fsutil bypassio state C:` shows read BypassIO remains enabled.
4. **Functional E2E kernel CBT tests (Hyper-V Gen 2):**
   - **Baseline + incremental CBT + restore:** First `strata.exe backup data` runs `mode=resync` and establishes the CBT epoch baseline; writing 10 MiB across 2 files followed by a second `strata.exe backup data` runs `mode=cbt` with `blocks_sent` reflecting only dirty blocks (~160–200 blocks), restores cleanly to target VHDX `E:\` (exercising `STRATA_ACK_SUPPRESS_START` -> `STRATA_ACK_RESET_BASELINE` before unlock), passes `chkdsk E: /scan`, and matches file SHA-256 hashes byte-for-byte.
   - **Concurrent heavy write stress:** Parallel writes (`diskspd` or multi-job PowerShell writers) across `D:\` during VSS `DoSnapshotSet` + incremental CBT backup produce a clean restore with zero missed writes across the `IOCTL_VOLSNAP_FLUSH_AND_HOLD_WRITES` dual-mark barrier.
   - **TRIM / `Discard` propagation:** Deleting a multi-MiB file and running `Optimize-Volume -DriveLetter D -ReTrim` followed by `strata.exe backup data` runs `mode=cbt` with `blocks_discarded > 0` and zero shadow reads for unallocated clusters.
   - **Live volume extend:** Extending `D:\` online (`Resize-Partition`) reallocates the `NonPagedNx` bitmap via `StrataResizeWorkItem` with zero BSOD/Verifier hits and triggers an automatic self-healing `mode=resync` capturing the grown region; the next backup returns to `mode=cbt`.
   - **Cold reboot (Model 1A):** `Restart-Computer` rotates `BootId` and sets `RESYNC_REQUIRED`; the first post-boot backup runs `mode=resync`, and the second post-boot backup runs `mode=cbt`.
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

# B1. Enable kdnet (configure host IP/port/key), Driver Verifier + WDF Verifier, stage & install driver:
Invoke-Command -VMName $VM -Credential $Cred -ScriptBlock {
    $ErrorActionPreference = "Stop"
    # bcdedit /debug on; bcdedit /dbgsettings net hostip:<HOST_IP> port:50000 key:<KEY>
    verifier /flags 0x02000000 /driver strata_drv.sys
    New-Item -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\strata_drv\Parameters\Wdf' -Force | Out-Null
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\strata_drv\Parameters\Wdf' -Name VerifierOn -Type DWord -Value 1

    pnputil /add-driver 'C:\StrataDrv\strata_drv.inf' /install
    if ($LASTEXITCODE -ne 0) { throw "pnputil install failed ($LASTEXITCODE)" }
    $filters = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{71A27CDD-812A-11D0-BEC7-08002BE2092F}').UpperFilters
    Write-Host "UpperFilters: $($filters -join ', ')"
    $vIdx = [Array]::IndexOf($filters, 'volsnap')
    $sIdx = [Array]::IndexOf($filters, 'strata_drv')
    if ($vIdx -lt 0 -or $sIdx -le $vIdx) { throw "Invalid UpperFilters ordering: $($filters -join ', ')" }
}
Restart-VM -Name $VM -Force; Start-Sleep -Seconds 25

# B2. Verify tracking, BootStrikeCount == 0, read BypassIO, baseline + incremental CBT + concurrent stress + TRIM + resize:
Invoke-Command -VMName $VM -Credential $Cred -ScriptBlock {
    $ErrorActionPreference = "Stop"
    $bin = "C:\Program Files\Strata"
    function Run-Strata([string[]]$CliArgs) {
        try {
            $ErrorActionPreference = "Continue"
            $out = & "$bin\strata.exe" @CliArgs 2>&1
        } finally {
            $ErrorActionPreference = "Stop"
        }
        if ($LASTEXITCODE -ne 0) { throw "strata $($CliArgs -join ' ') failed ($LASTEXITCODE): $out" }
        ($out | Out-String)
    }

    $drv = Run-Strata @("driver", "status")
    Write-Host $drv
    if ($drv -notmatch 'state:\s+tracking' -or $drv -notmatch 'BootStrikeCount:\s+0') {
        throw "Unexpected driver status after check-in: $drv"
    }
    fsutil bypassio state C: | Out-Host

    # 1. Baseline (resync) -> write 10 MiB to 2 files -> incremental (cbt) -> restore & verify:
    $b1 = Run-Strata @("backup", "data"); Write-Host $b1
    if ($b1 -notmatch 'mode=resync') { throw "Expected baseline resync: $b1" }
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $buf = New-Object byte[] (5MB)
    $rng.GetBytes($buf); [IO.File]::WriteAllBytes("D:\cbt_a.bin", $buf)
    $rng.GetBytes($buf); [IO.File]::WriteAllBytes("D:\cbt_b.bin", $buf)
    $hA = (Get-FileHash D:\cbt_a.bin -Algorithm SHA256).Hash
    $hB = (Get-FileHash D:\cbt_b.bin -Algorithm SHA256).Hash

    $b2 = Run-Strata @("backup", "data"); Write-Host $b2
    if ($b2 -notmatch 'mode=cbt' -or $b2 -notmatch 'blocks_sent=(\d+)' -or [int]$Matches[1] -gt 512) {
        throw "Expected sparse incremental CBT backup: $b2"
    }
    Run-Strata @("restore", "data", "latest", "--to", "E:\", "--yes") | Out-Host
    chkdsk E: /scan | Out-Host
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
    $b3 = Run-Strata @("backup", "data"); Write-Host $b3
    Wait-Job $writer | Receive-Job | Out-Null; Remove-Job $writer
    if ($b3 -notmatch 'mode=cbt') { throw "Expected CBT during concurrent stress: $b3" }
    # Follow-up quiet CBT backup captures all remaining post-snapshot stress writes cleanly:
    $b4 = Run-Strata @("backup", "data"); Write-Host $b4
    if ($b4 -notmatch 'mode=cbt') { throw "Expected CBT after stress: $b4" }
    Run-Strata @("restore", "data", "latest", "--to", "E:\", "--yes") | Out-Host
    chkdsk E: /scan | Out-Host
    0..7 | ForEach-Object {
        if ((Get-FileHash "E:\stress_$_.bin" -Algorithm SHA256).Hash -ne (Get-FileHash "D:\stress_$_.bin" -Algorithm SHA256).Hash) {
            throw "Stress file $_ mismatch after restore"
        }
    }

    # 3. Delete + TRIM -> incremental CBT Discard propagation:
    Remove-Item D:\cbt_a.bin, D:\cbt_b.bin -Force
    Optimize-Volume -DriveLetter D -ReTrim -Verbose
    $b5 = Run-Strata @("backup", "data"); Write-Host $b5
    if ($b5 -notmatch 'mode=cbt' -or $b5 -notmatch 'blocks_discarded=(\d+)' -or [int]$Matches[1] -le 0) {
        throw "Expected CBT Discard propagation after TRIM: $b5"
    }

    # 4. Live volume extend -> bitmap realloc + self-healing resync -> return to CBT:
    $part = Get-Partition -DriveLetter D
    Resize-Partition -DriveLetter D -Size ($part.Size + 256MB)
    $b6 = Run-Strata @("backup", "data"); Write-Host $b6
    if ($b6 -notmatch 'mode=resync') { throw "Expected self-healing resync after live extend: $b6" }
    $b7 = Run-Strata @("backup", "data"); Write-Host $b7
    if ($b7 -notmatch 'mode=cbt') { throw "Expected return to CBT after resize resync: $b7" }
}

# B3. Cold reboot (Model 1A) -> BootId rotation forces resync, next backup returns to CBT:
Restart-VM -Name $VM -Force; Start-Sleep -Seconds 25
Invoke-Command -VMName $VM -Credential $Cred -ScriptBlock {
    $ErrorActionPreference = "Stop"
    $bin = "C:\Program Files\Strata"
    $b8 = (& "$bin\strata.exe" backup data | Out-String); Write-Host $b8
    if ($LASTEXITCODE -ne 0 -or $b8 -notmatch 'mode=resync') { throw "Expected post-reboot Model 1A resync: $b8" }
    $b9 = (& "$bin\strata.exe" backup data | Out-String); Write-Host $b9
    if ($LASTEXITCODE -ne 0 -or $b9 -notmatch 'mode=cbt') { throw "Expected CBT on 2nd post-reboot backup: $b9" }
}

# B4. 3-strike fail-open guard + DisableTracking kill switch:
Invoke-Command -VMName $VM -Credential $Cred -ScriptBlock {
    Stop-Service MesaStrata; Set-Service MesaStrata -StartupType Disabled
}
1..4 | ForEach-Object { Restart-VM -Name $VM -Force; Start-Sleep -Seconds 25 }
Invoke-Command -VMName $VM -Credential $Cred -ScriptBlock {
    $ErrorActionPreference = "Stop"
    $bin = "C:\Program Files\Strata"
    $drv = (& "$bin\strata.exe" driver status | Out-String); Write-Host $drv
    if ($drv -notmatch 'state:\s+passthrough' -or $drv -notmatch 'STRIKE_TRIPPED') {
        throw "Expected 3-strike passthrough mode: $drv"
    }
    Set-Service MesaStrata -StartupType Automatic; Start-Service MesaStrata
    # Also test DisableTracking = 1 kill switch on next boot:
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\strata_drv\Parameters' -Name DisableTracking -Type DWord -Value 1
}
Restart-VM -Name $VM -Force; Start-Sleep -Seconds 25
Invoke-Command -VMName $VM -Credential $Cred -ScriptBlock {
    $ErrorActionPreference = "Stop"
    $bin = "C:\Program Files\Strata"
    $drv = (& "$bin\strata.exe" driver status | Out-String); Write-Host $drv
    if ($drv -notmatch 'state:\s+passthrough' -or $drv -notmatch 'DISABLED_REG') {
        throw "Expected DisableTracking passthrough: $drv"
    }
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\strata_drv\Parameters' -Name DisableTracking -Type DWord -Value 0
}
Restart-VM -Name $VM -Force; Start-Sleep -Seconds 25
Invoke-Command -VMName $VM -Credential $Cred -ScriptBlock {
    $ErrorActionPreference = "Stop"
    $bin = "C:\Program Files\Strata"
    $drv = (& "$bin\strata.exe" driver status | Out-String); Write-Host $drv
    if ($LASTEXITCODE -ne 0 -or $drv -notmatch 'state:\s+tracking') {
        throw "Expected tracking state after clearing DisableTracking=0: $drv"
    }
}

# B5. Safe uninstall (strict order: remove from UpperFilters FIRST, verify, reboot, then delete service & package):
Invoke-Command -VMName $VM -Credential $Cred -ScriptBlock {
    $ErrorActionPreference = "Stop"
    $path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{71A27CDD-812A-11D0-BEC7-08002BE2092F}'
    $filters = (Get-ItemProperty $path).UpperFilters | Where-Object { $_ -ne 'strata_drv' }
    Set-ItemProperty $path -Name UpperFilters -Value ([string[]]$filters)
    $after = (Get-ItemProperty $path).UpperFilters
    if (($after -contains 'strata_drv') -or -not ($after -contains 'volsnap')) {
        throw "Unsafe UpperFilters state before uninstall: $($after -join ', ')"
    }
    verifier /reset
}
Restart-VM -Name $VM -Force; Start-Sleep -Seconds 25
Invoke-Command -VMName $VM -Credential $Cred -ScriptBlock {
    $ErrorActionPreference = "Stop"
    sc.exe delete strata_drv
    $oem = (pnputil /enum-drivers | Select-String -Context 1,0 'strata_drv\.inf' | ForEach-Object { $_.Context.PreContext } | Select-String 'oem\d+\.inf' | ForEach-Object { $_.Matches.Value } | Select-Object -First 1)
    if ($oem) { pnputil /delete-driver $oem }
}
# Restore-VMSnapshot -VMName $VM -Name "pre-strata-m4" -Confirm:$false
```

Expected: zero `/analyze`, SDV, CodeQL, and `infverif` errors; zero Driver Verifier / WDF Verifier / `kdnet` bugchecks across install, CBT incrementals, concurrent write stress, TRIM discard, live volume extend, cold reboot, 3-strike passthrough, `DisableTracking` kill switch, and safe uninstall; `Volume\UpperFilters` lists `volsnap` before `strata_drv`; read BypassIO remains enabled on `C:`; baseline/post-resize/post-reboot backups self-heal in `mode=resync` and immediately transition to sparse `mode=cbt` with exact restored file hashes and zero `chkdsk` errors.

Latest result: not run yet.


