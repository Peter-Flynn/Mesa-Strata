# VERIFY

Checks the dev sandbox cannot run (no Nix daemon, no KVM, no real OpenZFS kernel module). Run commands from the repository root on `staging`.

Quick full NixOS KVM suite:

```sh
nix build -L .#checks.x86_64-linux.{fmt,clippy,package,vm-backup-restore,vm-crash-resume}
```

Devbox baseline verified in the sandbox (Linux userspace + fake ZFS + Windows cross-check):
`cargo fmt --all -- --check`, `rustfmt --check --edition 2024 $(find crates fuzz -name '*.rs')`, `cargo test -p strata-netd --test worker`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo clippy --workspace --all-targets --features strata-zfs/lzc,strata-zfsd/lzc,strata-client/lzc -- -D warnings`, `cargo test --workspace`, `cargo clippy -p strata-proto -p strata-blockio -p strata-svc --target x86_64-pc-windows-gnu -- -D warnings`, `cargo build -p strata-svc --target x86_64-pc-windows-gnu`, `x86_64-w64-mingw32-objdump -p target/x86_64-pc-windows-gnu/debug/strata-svc.exe | grep -i 'DLL Name:'` (zero `user32`/`gdi32`/`shell32`), `cargo check --manifest-path fuzz/Cargo.toml`.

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

