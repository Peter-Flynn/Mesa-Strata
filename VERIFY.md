# VERIFY

Checks the dev sandbox cannot run (no Nix daemon, no KVM, no real OpenZFS kernel module). Run commands from the repository root on `staging`.

Quick full NixOS KVM suite:

```sh
nix build -L .#checks.x86_64-linux.{fmt,clippy,package,vm-backup-restore,vm-crash-resume}
```

Devbox baseline verified in the sandbox (Linux userspace + fake ZFS + Windows cross-check):
`cargo fmt --all -- --check`, `rustfmt --check --edition 2024 $(find crates fuzz -name '*.rs')`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo clippy --workspace --all-targets --features strata-zfs/lzc,strata-zfsd/lzc,strata-client/lzc -- -D warnings`, `cargo test --workspace`, `cargo clippy -p strata-proto -p strata-blockio -p strata-svc --target x86_64-pc-windows-gnu -- -D warnings`, `cargo build -p strata-svc --target x86_64-pc-windows-gnu`, `x86_64-w64-mingw32-objdump -p target/x86_64-pc-windows-gnu/debug/strata-svc.exe | grep -i 'DLL Name:'` (zero `user32`/`gdi32`/`shell32`), `cargo check --manifest-path fuzz/Cargo.toml`.

## Nix package, clippy (with `lzc`) and pure offline build

Verifies pure offline Nix builds (`aws-lc-sys`, `zstd-sys`, `libzfs_core`/`libnvpair`), all eight binaries installed in `$out/bin/` (`strata`, `strata-init`, `strata-mountd`, `strata-netd`, `strata-open`, `strata-server`, `strata-zfsd`, `strata-zvalidate`), `fmt`, and `clippy` with and without `strata-zfs/lzc,strata-zfsd/lzc,strata-client/lzc`. The dev sandbox has no Nix daemon.

```sh
nix build -L .#checks.x86_64-linux.{fmt,clippy,package}
```

Expected: exit status 0 for all three checks; `$out/bin/` of `package` contains all eight executables.

Latest result: not run yet.

## Real-ZFS backup, restore, PR `#18861` overlay, block storage and isolation

Verifies the full dataset, zvol, and Model B block paths on real OpenZFS 2.4.4 with the `nix/patches/openzfs-18861-receive-spill-oob.patch` kernel module overlay (`boot.zfs.modulePackage`): Option C TLS 1.3 Server-RPK (`X25519MLKEM768` + AES-256-GCM) with prefix-locked `SignTlsServerVerify` IPC, `zfsd`-enforced Ed25519 auth (key rotation, wrong key and wrong server pin rejection without lockout, `Role::RestoreOnly` via offline `recoveryPublicKeys` and `strata-server restore-token` / `revoke` over `admin.sock`), `libzfs_core` calls (`lzc_get_holds`, retryable init, partial-failure retention destroy), killable `Job::Child` restore `zfs send`, `zfs allow` delegation preservation and local `zfs promote` on incremental clone `restore --replace`, systemd hardening of `strata-zfsd` (no `/var/lib/strata/blk` `ReadWritePaths`), `strata-netd` (+ `--worker` seccomp), `strata-mountd` (`PrivateNetwork=true`, `RuntimeDirectoryPreserve=yes`, `SO_PEERCRED`, host-namespace `zfs mount`, `ZFS_SUPER_MAGIC`-verified `dir_fd` over `SCM_RIGHTS`, `_clones` cleanup), `strata-open` (`PrivateNetwork=true`, `0700` `/run/strata-open`, `SO_PEERCRED`, ZFS snapshot RO mount, bounded `ext4` `FIFREEZE`→`O_DIRECT`→`memfd`→`FITHAW`, `vfat` `syncfs` + `BLKFLSBUF` + `POSIX_FADV_DONTNEED` live read), `strata-backup@` (`StateDirectory=strata-client`), `strata-client-net@` (zero keys), and non-root `strata-stale.service` spanning `ds/` and `blk/`, `randomizedDelaySec` / `staleAfter` / `TZ=UTC` interval reporting, full + incremental + resumed raw encrypted OpenZFS 2.4.4 `NV_ENCODE_NATIVE` streams, `strata-zvalidate` exit codes (`0`/`1`/`2`) and malformed-stream rejection leaving zero `%recv` state, single-dataset block storage (`direct=disabled` + `O_DIRECT` `DMU_UNCACHEDIO`, `recordsize=64K` default and `128K` via `blockSources`, `compression=zstd-3`, `checksum=blake3`, `logbias=throughput` on `blk`, `0400` file modes between sessions, zero-TXG stat-cache skip, incremental two-step resync + hole punch + non-aligned resize, `Full` and `Role::RestoreOnly` `--delta` restore), independent-sibling `<source>.g<N>` dataset and block rebase (`origin == "-"`), and `volmode=none` (no `/dev/zvol` nodes). Note: real LVM (thick and thin LV) snapshot capture under `strata-open.service`'s `PrivateNetwork=true` + `RestrictAddressFamilies=AF_UNIX` sandbox (where `lvm2` udev sync may interact with netlink isolation) is not exercised by this VM and should be verified on a real LVM host; `strata-open` falls back cleanly to Tier 3/4 if `lvcreate` fails. The sandbox has no KVM, no ZFS kernel module, and no root mount/freeze privileges.

```sh
nix build -L .#checks.x86_64-linux.vm-backup-restore
```

Expected: exit status 0 with every subtest passing: tree and isolation properties (`logbias=latency` on `ds`, `logbias=throughput` on `blk`, `_clones`, full delegations), first backup full, incrementals/holds/retention (`strata:interval == 3900`), zvol source (`staleAfter` -> `21600`, no `/dev/zvol`), raw encrypted full/incremental/resumed sends, `strata-zvalidate` stream rejection, `snapshotPattern` mode, list and restore, replace (busy refusal, `home` replace + post-replace backup, incremental clone `snaps` replace + `promote` + `zfs destroy -r <old>` + post-replace backup), block file source (`strata-mountd` `dir_fd`, ZFS properties, `0400` modes, zero-TXG unchanged stat skip, incremental resync + hole punch + unaligned resize, full and `Role::RestoreOnly` `--delta` restore), raw block devices (`ext4` `FIFREEZE` + `e2fsck` + post-mutation backup #2, `vfat` `syncfs` + `BLKFLSBUF` live read + post-mutation backup #2, `blockSources` `128K` override), block `--replace` and independent-sibling block rebase, server status and non-root `strata-stale.service` textfile (`0644`) across `ds/` and `blk/`, dataset rebase and old-branch removal, privilege split, and wrong key / wrong server pin / key rotation / `Role::RestoreOnly` enforcement.

Latest result: not run yet.

## Power cuts and resume on real ZFS (datasets and block storage)

Verifies on real OpenZFS 2.4.4 under a 40 mbit `tc tbf` link (polling `zfs get used` and persisted `hashes.l1` instead of sleeps, with clean post-crash `zpool import` and zero 60s boot stall):
- **Dataset streams:** `receive_resume_token` state survives a server power cut and a client power cut mid-stream (160 MiB), the resume token advances (`tok2 != tok1`) after server cleanup, `lzc_send_resume` completes the transfer, and the restored dataset matches byte for byte.
- **Block storage:** a client power cut mid-transfer after the 256 MiB checkpoint preserves `strata:in_progress` and synced checkpoint state on the server; simulating a stale `hashes.l1` (between `fdatasync(hashes)` and `fdatasync(hashes.l1)`) while reverting group 0 and mutating block 16 on the client proves `rebuild_l1_from_l0()` prevents silent corruption, skips unchanged checkpointed groups, clears `strata:in_progress` on commit, restores `0400` modes, and restores byte for byte.

The sandbox cannot crash a kernel holding a real pool.

```sh
nix build -L .#checks.x86_64-linux.vm-crash-resume
```

Expected: exit status 0; all six subtests pass ("server power cut mid-stream leaves resumable state", "client power cut during the resumed run advances the resume token", "next run resumes and completes", "restored data matches", "block backup client power cut after checkpoint leaves strata:in_progress", and "block resume rebuilds stale hashes.l1, repairs reverted blocks, and commits intact").

Latest result: not run yet.

## Windows Win32 refusals, dynamic VSS COM, exclusions, and QD=32 IOCP volume reader

Verifies `strata_svc::win` (`refusals`, `vss`, `exclusions_win`, `iocp_reader`) on a native Windows 11 Enterprise Hyper-V Gen 2 VM under `LocalSystem` / elevated Administrator:
- **Refusals:** WMI `Win32_EncryptableVolume` + raw `\\.\PhysicalDriveN` `"-FVE-FS-"` refusal (including Win11 24H2/25H2 clear-key Auto-DE), USB/SD/removable-MMC bus refusal while permitting VHDX SCSI/NVMe/SATA/soldered eMMC, TCG Opal NVMe/SCSI `0xA2` and SATA `0x5C`/`0x5D` passthrough cleanly passing on non-TCG VHDX and refusing locked Opal devices, and MBR `0x42` / GPT LDM dynamic-disk detection.
- **Dynamic VSS COM:** `LoadLibraryExW(vssapi.dll, LOAD_LIBRARY_SEARCH_SYSTEM32)`, `VSS_CTX_BACKUP` (auto-recovery ON), `VSS_BT_COPY` (`bBackupBootableSystemState = true`), `IVssAsync` polling + cancellation, `VssFreeSnapshotPropertiesInternal`, and zero leaked shadow copies (`vssadmin list shadows`) on both `complete(true)` and early `Drop`/error paths.
- **Exclusions & QD=32 IOCP reader:** `SeBackupPrivilege` + `SeManageVolumePrivilege` volume-handle `$BadClus:$Bad`, `pagefile.sys` (`ERROR_FILE_NOT_FOUND` tolerated) / `swapfile.sys` / `hiberfil.sys` / VSS diff-area / `FilesNotToSnapshot` reparse-free walk, `FSCTL_ALLOW_EXTENDED_DASD_IO` reaching the partition-end NTFS backup boot sector, `FSCTL_GET_VOLUME_BITMAP` pagination + ReFS/FAT `all_allocated` fallback, `NtSetInformationThread(ThreadIoPriority=22, IoPriorityLow=1)` + `THREAD_PRIORITY_BELOW_NORMAL`, QD=32 LBA-ordered reads with sub-64 KiB partial exclusion zeroing, and 64 KiB error-split reporting on media errors.

The Linux dev sandbox has no Windows kernel, WMI, VSS service, or Hyper-V Gen 2 VM.

```powershell
# Run on the Windows 11 Enterprise Hyper-V Gen 2 VM (elevated / LocalSystem) after building with MSVC:
cargo test -p strata-svc --target x86_64-pc-windows-msvc
vssadmin list shadows
```

Expected: zero leaked shadow copies after snapshot creation/completion/drop; BitLocker and USB/SD volumes refused; VHDX NTFS volume snapshot reads match live volume clusters including the partition-end backup boot sector with excluded extents zeroed.

Latest result: not run yet.

## Windows Session-0 AppContainer sandbox, overlapped pipes, DPAPI custody, and volume backup/restore

Verifies `strata_svc::win::{pipe, appcontainer, dpapi}`, `backup::backup_volume_source`, and `restore::VolumeRestoreTarget` on a native Windows 11 Enterprise Hyper-V Gen 2 VM under `LocalSystem` (Session 0):
- **Overlapped pipes:** CSPRNG `\\.\pipe\strata-<hex>` session pipe pairs (`D:P(A;;GA;;;SY)`, `PIPE_REJECT_REMOTE_CLIENTS`, inherited client handle with `SECURITY_ANONYMOUS`) and `\\.\pipe\strata-svc` admin pipe (`D:P(A;;GA;;;SY)(A;;GA;;;BA)`), `CancelIoEx` cancellation, and non-admin access denial.
- **Session-0 `LocalService` AppContainer (`MesaStrata.NetChild`):** `LogonUserW("LocalService")` + `CreateAppContainerProfile` / `DeriveAppContainerSidFromAppContainerName`, strictly `WinCapabilityInternetClientSid` + `WinCapabilityPrivateNetworkClientServerSid`, `HANDLE_LIST` (2 pipe handles only), `JOB_LIST` (`KILL_ON_JOB_CLOSE | ACTIVE_PROCESS=1 | UILIMIT_ALL`), pre-resume `TokenIsAppContainer != 0` & `IsProcessInJob != 0` checks, zero static `user32`/`gdi32`/`shell32` imports (`dumpbin /imports strata-svc.exe`), and immediate child termination on `NetChildHandle` drop.
- **DPAPI & protected ACLs:** `%ProgramData%\Strata` DACL (`D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` verified via `icacls`), `CryptProtectData`/`CryptUnprotectData` (`CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN`, domain entropy), and atomic `MoveFileExW` key persistence.
- **Volume backup & restore:** `backup_volume_source` end-to-end (refusal check -> `ChangeTracker` -> VSS `VSS_BT_COPY` -> exclusions -> QD=32 IOCP -> AppContainer `--net-child` -> server `Committed` -> `vss.complete(true)` -> `tracker.ack_commit()`), and `VolumeRestoreTarget` (`IOCTL_DISK_GET_LENGTH_INFO >= size_bytes`, `FSCTL_ALLOW_EXTENDED_DASD_IO`, `FSCTL_LOCK_VOLUME`, `FSCTL_DISMOUNT_VOLUME`, full and `--delta` restore, clean unlock on drop).

The Linux dev sandbox cannot execute Windows Session-0 AppContainer tokens, DPAPI, or raw NTFS volume lock/dismount IOCTLs.

```powershell
# Run on the Windows 11 Enterprise Hyper-V Gen 2 VM (Session 0 LocalSystem / elevated) after MSVC build:
dumpbin /imports target\x86_64-pc-windows-msvc\release\strata-svc.exe
icacls C:\ProgramData\Strata
cargo test -p strata-svc --target x86_64-pc-windows-msvc
```

Expected: `dumpbin /imports` lists zero `user32.dll`, `gdi32.dll`, or `shell32.dll` imports; `C:\ProgramData\Strata` grants access exclusively to `SYSTEM` and `BUILTIN\Administrators` with inheritance disabled; AppContainer `--net-child` runs with `TokenIsAppContainer=1`, completes TLS 1.3 + `SignAuth` backup/restore against the NixOS server, and exits immediately when the job closes; volume backup/restore matches byte for byte on a dedicated test VHDX volume.

Latest result: not run yet.
