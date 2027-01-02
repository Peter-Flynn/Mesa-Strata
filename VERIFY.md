# VERIFY

Checks the dev sandbox cannot run (no Nix daemon, no KVM, no real OpenZFS kernel module). Run commands from the repository root on `staging`.

Quick full NixOS KVM suite:

```sh
nix build -L .#checks.x86_64-linux.{fmt,clippy,package,vm-backup-restore,vm-crash-resume}
```

Devbox baseline verified in the sandbox (Linux userspace + fake ZFS + C11 CBT driver core + Windows cross-check + UI/packaging checks):
`make -C drivers/strata-drv check`, `cargo fmt --all -- --check`, `rustfmt --check --edition 2024 $(find crates fuzz/fuzz_targets -name '*.rs')`, `cargo build --workspace`, `cargo test -p strata-netd --test worker`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo clippy --workspace --all-targets --features strata-zfs/lzc,strata-zfsd/lzc,strata-client/lzc -- -D warnings`, `cargo test --workspace`, `cargo check --target x86_64-pc-windows-gnu -p strata-proto -p strata-blockio -p strata-disk -p strata-svc -p strata-restore -p strata-ui`, `cargo clippy -p strata-proto -p strata-blockio -p strata-disk -p strata-svc -p strata-restore -p strata-ui --target x86_64-pc-windows-gnu -- -D warnings`, `cargo build -p strata-svc -p strata-restore -p strata-ui --target x86_64-pc-windows-gnu`, `cargo build --release -p strata-restore --target x86_64-pc-windows-gnu`, `x86_64-w64-mingw32-objdump -p target/x86_64-pc-windows-gnu/release/strata-restore.exe | grep -i 'DLL Name:'` (minimal WinRE DLLs: zero `user32`/`gdi32`/`shell32`/`ole32`/`oleaut32`/`userenv`/`crypt32`/`setupapi`/`vssapi`/`virtdisk`/`rpcrt4`; note GNU debug builds retain uncalled `libstd` `std::env::home_dir` -> `USERENV.dll` until section GC/LTO runs in `--release` or MSVC `+crt-static`), `x86_64-w64-mingw32-objdump -p target/x86_64-pc-windows-gnu/debug/{strata-svc,strata-cli}.exe | grep -i 'DLL Name:'` (zero `user32`/`gdi32`/`shell32`), `node --check crates/strata-ui/assets/app.js`, `python3 -c 'import xml.etree.ElementTree as ET; [ET.parse(p) for p in ("packaging/windows/MesaStrata.wxs", "packaging/windows/MesaStrata.wixproj")]'`, `cargo check --manifest-path fuzz/Cargo.toml`, `cargo clippy --manifest-path fuzz/Cargo.toml -- -D warnings`.

## Nix package, clippy (with `lzc`) and pure offline build

Verifies pure offline Nix builds (`aws-lc-sys`, `zstd-sys`, `libzfs_core`/`libnvpair`), `checkType = "debug"` test isolation, all nine release binaries installed in `$out/bin/` (`strata`, `strata-init`, `strata-mountd`, `strata-netd`, `strata-open`, `strata-restore`, `strata-server`, `strata-zfsd`, `strata-zvalidate`) with zero `STRATA_FAULT` symbols and `libzfs_core` linked into `strata-zfsd`, `strata-server`, and `strata`, `fmt`, and `clippy` with and without `strata-zfs/lzc,strata-zfsd/lzc,strata-client/lzc`. The dev sandbox has no Nix daemon.

```sh
nix build -L .#checks.x86_64-linux.{fmt,clippy,package}
```

Expected: exit status 0 for all three checks; `$out/bin/` of `package` contains all nine executables with no `STRATA_FAULT` symbols and `libzfs_core` dynamic linkage on `strata-zfsd`, `strata-server`, and `strata`.

Latest result: not run yet.

## Real-ZFS backup, restore, PR `#18861` overlay, block storage, Disk sources and isolation

Verifies the full dataset, zvol, Model B block, and multi-dataset `SourceKind::Disk` paths on real OpenZFS 2.4.4 with the `nix/patches/openzfs-18861-receive-spill-oob.patch` kernel module overlay (`boot.zfs.modulePackage` on both `services.strata.server` and `services.strata.client` when dataset sources are configured, with `client` deferring to `server` only when `server` also enables `patchOpenZfs18861`, and `>= 2.4.4` assertions on both): Option C TLS 1.3 Server-RPK (`X25519MLKEM768` + AES-256-GCM) with prefix-locked `SignTlsServerVerify` IPC, `zfsd`-enforced Ed25519 auth (key rotation, wrong key and wrong server pin rejection without lockout, `Role::RestoreOnly` via offline `recoveryPublicKeys` and `strata-server restore-token` / `revoke` over `admin.sock`), `libzfs_core` calls (`lzc_get_holds`, batched `lzc_hold`/`lzc_release` with zero-TXG healthy `BeginBackup` hold checks, retryable init, atomic multi-dataset `lzc_snapshot`, partial-failure retention destroy under foreign holds while maintaining a single `strata-base` hold on the newest snapshot), killable `Job::Child` restore `zfs send`, `zfs allow` delegation preservation and local `zfs promote` on incremental clone `restore --replace`, systemd hardening of `strata-init` (`mountpoint=none` + `overlay=off` on `<pool>/strata`, `canmount=off, mountpoint=legacy` on `_clones` and `<client>/blk`, `root:root` `0755` `/var/lib/strata/server`, least-privilege per-subtree delegations on `_clones`/`<client>/ds`/`<client>/blk` with zero delegations on `<pool>/strata`/`_server`/`<client>`) / `strata-client-init` (non-mount-namespace directives), `strata-zfsd` (empty `ReadWritePaths`; `ProtectSystem=strict` mounts `/var/lib/strata/server` read-only; `LimitNOFILE=16384`), `strata-netd` (+ `--worker` seccomp + `strata-zfsd.socket` ordering), `strata-mountd` (`PrivateNetwork=true`, `RuntimeDirectoryPreserve=yes`, `SO_PEERCRED`, `type=filesystem` + `mountpoint=legacy` verification without mutating ZFS `mountpoint`/`canmount`, host-rootfs `0700 root:root` directories under `/var/lib/strata/blk/<client>/<member>`, `/var/lib/strata/blk-parts/<client>/<member>/<part>`, and `/run/strata-mountd/<id>` with `O_NOFOLLOW` + empty-dir checks, direct single-dataset Linux `mount(2)` (`MS_NOSUID|MS_NODEV|MS_NOEXEC|MS_NOATIME`, plus `MS_RDONLY` + `"ro"` for read-only) / `umount2(2)`, `ZFS_SUPER_MAGIC` + cross-`st_dev` + `/proc/self/mountinfo` source/dev/mode verification returning `dir_fd` over `SCM_RIGHTS`, unmount-on-failure cleanup, owner-scoped `_clones/{z,s}-*` sweep, and regression check confirming `canmount=on` descendants created/cloned under `blk` or `_clones` inherit `mountpoint=legacy` and never auto-mount during `MountOpen` or `zfs mount -a`), `strata-open` (`PrivateNetwork=true`, `0700` `/run/strata-open`, startup stale mount sweep, `SO_PEERCRED`, ZFS snapshot RO `nosuid,nodev,noexec` mount, bounded `ext4` pre-freeze setup + `FIFREEZE`→`O_DIRECT`→sparse `memfd`→`FITHAW`, `vfat` `syncfs` + `BLKFLSBUF` + `POSIX_FADV_DONTNEED` live read), `strata-backup@` (`StateDirectory=strata-client`, `strata-client-net.socket` ordering), `strata-client-net@` (zero keys, `Nice=10`), non-root `strata-stale.service` spanning `ds/` and `blk/`, and non-root `strata-scrub-report.service` (`zpool status -j --json-int`, `strata-server scrub-report --verify-manifests` / `--verify-data`, `0644` `/var/lib/strata-metrics/strata-scrub.prom`, enriched `strata-server status [--json]`, and zero leaked `_clones`), `randomizedDelaySec` / `staleAfter` / `TZ=UTC` interval reporting, full + incremental + resumed raw encrypted and non-raw OpenZFS 2.4.4 `NV_ENCODE_NATIVE` streams through the hardened `strata-zvalidate` (including `--objset-type zfs|zvol` pinning, real `DRR_FREE` aligned hole-punch + mid-block truncate tail `DRR_FREE(DMU_OBJECT_END)`/`DRR_WRITE`, non-raw `xattr=sa` `DRR_SPILL` SA payload validation, and raw LZ4-compressed `DRR_SPILL` resize exercising the OpenZFS PR `#18861` `receive_spill` fix on both server backup and incremental client restore via `-o origin=` with `getfattr` round-trip assertions), `strata-zvalidate` exit codes (`0`/`1`/`2`) and malformed-stream rejection leaving zero `%recv` state, encrypted server `<pool>/strata` (`encryptionroot` non-raw vs raw backup and restore), single-dataset block storage (`direct=disabled` + `O_DIRECT` `DMU_UNCACHEDIO`, `recordsize=64K` default and `128K` via `blockSources`, `compression=zstd-3`, `checksum=blake3`, `logbias=throughput` on `blk`, `0400` file modes between sessions, zero-TXG stat-cache skip within `interval / 2` (and zero-read heartbeat commits once stale or `interval` changes), incremental two-step resync + hole punch + non-aligned resize, `Full` and `Role::RestoreOnly` `--delta` restore), multi-dataset `Disk` sources (`strata:kind=disk`, `layout.json` `0400`, batched pre-commit `@ckpt-*` and atomic single-TXG parent+children `lzc_snapshot`, mirrored `strata-base` holds, `strata-restore` Full + `--delta` + `volume --partition` restore onto a larger raw image, independent-sibling `<disk>.g<N>` rebase with `@ckpt-0` baseline preservation, errlist-guided batched atomic retention prune with per-generation fallback, and child-first `strata-server forget`), independent-sibling `<source>.g<N>` dataset and block rebase (`origin == "-"`), and `volmode=none` (no `/dev/zvol` nodes). Note: real LVM (thick and thin LV) snapshot capture under `strata-open.service`'s `PrivateNetwork=true` + `RestrictAddressFamilies=AF_UNIX` sandbox (where `lvm2` udev sync may interact with netlink isolation) is not exercised by this VM and should be verified on a real LVM host; `strata-open` falls back cleanly to Tier 3/4 if `lvcreate` fails. The sandbox has no KVM, no ZFS kernel module, and no root mount/freeze privileges.

```sh
nix build -L .#checks.x86_64-linux.vm-backup-restore
```

Expected: exit status 0 with every subtest passing: tree and isolation properties (`mountpoint=none` on `tank/strata` and `tank/strata/client/ds`, `canmount=off, mountpoint=legacy` on `tank/strata/_clones` and `tank/strata/client/blk`, `logbias=latency` on `ds`, `logbias=throughput` on `blk`, exact per-subtree delegations on `_clones`/`ds`/`blk` with zero delegations on `tank/strata`, `_server`, and `tank/strata/client`), first backup full, incrementals/holds/retention (`strata:interval == 3900`, aligned hole-punch + mid-block truncate `DRR_FREE` and non-raw `xattr=sa` `DRR_SPILL` resize through `strata-zvalidate`, foreign-hold `other` preservation across `keep=3` rollover with exactly one `strata-base` hold on the newest snapshot before and after release), zvol source (`staleAfter` -> `21600`, no `/dev/zvol`), raw encrypted full/incremental/resumed sends (including aligned hole-punch + mid-block truncate `DRR_FREE`, raw LZ4-compressed `DRR_SPILL` resize under PR `#18861` on both server backup and incremental client restore via `-o origin=rpool/secret-g1@<g1>` with `encryptionroot == rpool/secret-g1`, non-`--replace` raw filesystem restores staying unmounted with `setuid=off,devices=off,exec=off` verified via `findmnt` `nosuid,nodev,noexec` after `zfs load-key` + `zfs mount`, and `getfattr` verification on both full and incremental restores), `strata-zvalidate` stream rejection (including `--require-raw` rejecting plaintext streams and accepting real `zfs send -w` streams), `snapshotPattern` mode, list and restore (including `getfattr` verification of restored `user.strata_spill`, and confirming non-`--replace`, non-raw filesystem restores receive with `-u`, set `setuid=off,devices=off,exec=off`, and mount with `findmnt` `nosuid,nodev,noexec` while zvol restores skip filesystem-only properties cleanly), replace (busy refusal, `home` default-`canmount` replace restoring `canmount=on,mounted=yes` via `zfs set` without `zfs inherit canmount` + post-replace backup, incremental clone `snaps` replace + `promote` + `zfs destroy -r <old>` + post-replace backup), block file source (`strata-mountd` `dir_fd`, inherited `mountpoint=legacy`, direct `mount(2)` with `nosuid,nodev,noexec,noatime` verified via `findmnt`, root-owned `0700` `/var/lib/strata/blk`, ZFS properties, `0400` modes, zero-TXG unchanged stat skip, zero-read heartbeat commit on `interval_secs` change with zero `rpool/files` ZFS snapshot capture and preserved `0400` modes, incremental resync + hole punch + unaligned resize, full and `Role::RestoreOnly` `--delta` restore), `mountpoint=legacy` descendant non-auto-mount regression (`canmount=on` children created/cloned as `strata-zfs` under `blk` and `_clones` inherit `mountpoint=legacy`, refuse `zfs set mountpoint`/`canmount`, and never auto-mount during `MountOpen` or `zfs mount -a`), raw block devices (`ext4` `FIFREEZE` + `e2fsck` + post-mutation backup #2, `vfat` `syncfs` + `BLKFLSBUF` live read + post-mutation backup #2, `blockSources` `128K` override), block `--replace` and independent-sibling block rebase, server status and non-root `strata-stale.service` textfile (`0644`) across `ds/` and `blk/`, dataset rebase and old-branch removal, privilege split, wrong key / wrong server pin / key rotation / `Role::RestoreOnly` enforcement, multi-dataset `Disk` source (root-owned `0700` `/var/lib/strata/blk-parts/...` partition mounts with inherited `mountpoint=legacy` and `nosuid,nodev,noexec,noatime` verified via `findmnt`, atomic single-TXG `lzc_snapshot`, `strata-restore` Full + `--delta` + `volume --partition`, independent-sibling `<disk>.g<N>` rebase, retention prune), server scrub report & RO manifest verification (pre-scrub never-scrubbed exit `1`, real `zpool scrub -w tank`, non-root `strata-scrub-report.service` `0644` `strata-scrub.prom`, enriched `strata-server status [--json]`, `--verify-data --json` across block + `sysdisk`, negative `hashes.l1` corruption exit `1` using legacy `mount -t zfs`, and zero leaked `_clones`), `strata-server forget` of `client/sysdisk`, and encrypted server `tank/strata` non-raw (`encryptionroot == tank/strata`, restores unencrypted mounted with `setuid=off,devices=off,exec=off` and `findmnt` `nosuid,nodev,noexec` without `zfs load-key`) vs raw (`encryptionroot == tank/strata/client/ds/secret`, `keystatus == unavailable`, restores encrypted unmounted with `setuid=off,devices=off,exec=off` and `findmnt` `nosuid,nodev,noexec` after `zfs load-key` + `zfs mount`) backup and restore (including `getfattr` verification).

Latest result: not run yet.

## Power cuts and resume on real ZFS (datasets and block storage)

Verifies on real OpenZFS 2.4.4 under a 40 mbit `tc tbf` link (polling `zfs get used` and persisted `hashes.l1` instead of sleeps, with clean post-crash `zpool import` and zero 60s boot stall):
- **Dataset streams:** `receive_resume_token` state survives a server power cut and a client power cut mid-stream (160 MiB), the resume token advances (`tok2 != tok1`) after server cleanup, `lzc_send_resume` completes the transfer through the hardened `strata-zvalidate`, and the restored dataset matches byte for byte.
- **Block storage:** a client power cut mid-transfer after the 256 MiB checkpoint preserves `strata:in_progress` and ephemeral `@ckpt-1` on the server; zeroing group 0 in working `hashes.l1` and snapshotting `@ckpt-2` (so stale L1 survives rollback and `destroy_ckpt_snapshots(..., keep_newest=true)` prunes `@ckpt-1`) plus corrupting block 32 in working `data` after `@ckpt-2` while zeroing group 0 and mutating block 16 on the client proves crash-resume independently executes both `lzc_rollback` to `@ckpt-2` and `rebuild_l1_from_l0()`, skips unchanged checkpointed groups, clears `strata:in_progress` and destroys all `@ckpt-*` on commit, restores `0400` modes, and restores byte for byte.

The sandbox cannot crash a kernel holding a real pool.

```sh
nix build -L .#checks.x86_64-linux.vm-crash-resume
```

Expected: exit status 0; all six subtests pass ("server power cut mid-stream leaves resumable state", "client power cut during the resumed run advances the resume token", "next run resumes and completes", "restored data matches", "block backup client power cut after checkpoint leaves strata:in_progress", and "block resume rebuilds stale hashes.l1, repairs reverted blocks, and commits intact").

Latest result: not run yet.

## Real-ZFS authoritative snapshot timestamps (`strata:time` vs `DRR_BEGIN.drr_creation_time`)

Verifies on real OpenZFS `>= 2.4.4` that `dmu_recv_end_sync` copies client-supplied `DRR_BEGIN.drr_creation_time` into the received snapshot's ZFS `creation` property while `strata-zfsd` (`ops::prune`, `ops::snapshot_info`, and `admin::collect`) strictly relies on authoritative server timestamps (`strata:time`, with server-minted snapshot name fallback if `strata:time` is absent) so a compromised `ReadWrite` client cannot forward-date or backdate `drr_creation_time` to drop daily anchors, silence `strata-stale.service`, or spoof `SnapshotInfo.unix_time`. The dev sandbox has no real OpenZFS kernel module.

```sh
# On a real OpenZFS >= 2.4.4 server with a dataset source receiving snapshots from a client
# (including older existing snapshots via `snapshotPattern` or a test stream with patched
# DRR_BEGIN offset 24 `drr_creation_time` set to `now + 365d` or `now - 10d`):
SNAP=$(zfs list -H -t snapshot -o name -s createtxg tank/strata/client/ds/home | tail -n1)
zfs get -Hp -o property,value creation,strata:time "$SNAP"
strata-server status --json | jq '.sources[] | select(.source == "home") | .newest'
# Crash-fallback check (remove `strata:time`, verify server-minted snapshot name timestamp is used):
zfs inherit strata:time "$SNAP"
strata-server status --json | jq '.sources[] | select(.source == "home") | .newest'
```

Expected: `zfs get -Hp` shows `creation` reflecting the sender's `DRR_BEGIN.drr_creation_time` (distinct from `strata:time` on older/forged streams), while `strata-server status --json` (both before and after `zfs inherit strata:time`), `strata snapshots`, `strata-server check-stale`, and `dailies` retention pruning use the server's authoritative commit/name timestamp and preserve historical daily anchors.

Latest result: not run yet.

## Real-Linux `btrfs` / `bcachefs` snapshots, raw-device `syncfs`, and multi-device members

Verifies `strata-open` and Linux raw-device restore against real Linux `btrfs` and `bcachefs` mounts (where `sb->s_dev` uses anonymous `major == 0`, every `btrfs` subvolume has a distinct `st_dev` minor `0:M_root != 0:M_sb`, multi-device `btrfs` exposes secondary members only under `/sys/fs/btrfs/<fsid>/devices/*`, and multi-device `bcachefs` joins members with `:` in `/proc/self/mountinfo`):
1. **`btrfs` file snapshot (directly mounted vs nested unmounted subvolume):** On a root-owned (`0755`) mounted `btrfs` subvolume `/mnt/btrfs`, backing up a regular file directly in `/mnt/btrfs/vm.img` resolves the mount via `/proc/self/fdinfo` `mnt_id`, passes `fstat(&parent_fd).st_dev == pre_meta.dev`, creates and cleans up `.strata-file-snap-*` cleanly (`snapshot_consistent = true`), and restores byte for byte. Backing up a file inside a nested unmounted subvolume `/mnt/btrfs/nested/vm.img` fails fast before calling `btrfs subvolume snapshot` with a warning (`nested unmounted btrfs subvolume`) and falls back to live read cleanly.
2. **Mounted `btrfs` / `bcachefs` raw-device `syncfs()`:** Backing up a mounted `btrfs` or `bcachefs` raw block device verifies `fd_mount_id == mount.mount_id` and non-FUSE superblock magic and invokes `syncfs()` without logging `"skipping syncfs"`.
3. **Multi-device `btrfs` and `bcachefs` members:** On a 2-device `btrfs` filesystem (`/dev/vdb1` + `/dev/vdc1`, where `/proc/self/mountinfo` lists only `/dev/vdb1`) and a 2-device `bcachefs` filesystem (`mount_source = /dev/vdd1:/dev/vde1`), `strata-open` recognizes secondary members as mounted (running `syncfs()`), `strata restore --to <secondary-member> --yes` refuses to overwrite the mounted member, and attaching a USB secondary member causes `strata-open` to refuse files on that mount.
4. **Mounted child partitions and `dm-crypt` / LVM holders:** Backing up a raw whole disk with a mounted child partition (e.g., `/dev/loop4` with `/dev/loop4p1` mounted) or a raw partition / LVM LV with a mounted `dm-crypt` holder (`/dev/loop4p2` or `/dev/vg/lv` -> `/dev/mapper/strata-crypt` mounted) detects the indirect mount via `/sys/dev/block/<maj>:<min>` child partitions / recursive `holders/*`, verifies `st_dev == makedev(mount.major, mount.minor)`, runs `syncfs()` on each distinct mounted superblock without logging `"skipping syncfs"` (never attempting `FIFREEZE` on indirect mounts), and logs the crash-consistent warning (marking LUKS-on-LVM snapshots `snapshot_consistent = false`).

The dev sandbox has no root mount privileges and no kernel `btrfs`/`bcachefs`/`dm-crypt` mounts.

```sh
# As root on a Linux host with btrfs-progs (and bcachefs-tools / cryptsetup):
# 1. Directly mounted btrfs subvolume + nested unmounted subvolume:
mkfs.btrfs -f /dev/loop0 /dev/loop1
install -d -m 0755 /mnt/strata-btrfs
mount /dev/loop0 /mnt/strata-btrfs
dd if=/dev/urandom of=/mnt/strata-btrfs/direct.img bs=1M count=2 status=none
btrfs subvolume create /mnt/strata-btrfs/nested
dd if=/dev/urandom of=/mnt/strata-btrfs/nested/nested.img bs=1M count=2 status=none
# Configure file sources `btrfs_direct` (/mnt/strata-btrfs/direct.img), `btrfs_nested` (/mnt/strata-btrfs/nested/nested.img),
# and device source `btrfs_dev2` (/dev/loop1), then run backups via strata-open and inspect journalctl -u strata-open:
# - `btrfs_direct`: creates & deletes `.strata-file-snap-*` (0 leftover subvols)
# - `btrfs_nested`: warns "nested unmounted btrfs subvolume", falls back to live read without running `btrfs subvolume snapshot`
# - `btrfs_dev2`: detects `/mnt/strata-btrfs` via `/sys/fs/btrfs/<fsid>/devices/*` and runs `syncfs` without "skipping syncfs"
# - `strata restore btrfs_dev2 latest --to /dev/loop1 --yes`: refuses mounted secondary btrfs member

# 2. Multi-device bcachefs:
bcachefs format -f /dev/loop2 /dev/loop3
install -d -m 0755 /mnt/strata-bch
mount -t bcachefs /dev/loop2:/dev/loop3 /mnt/strata-bch
# Configure device source `bch_dev2` (/dev/loop3), run backup via strata-open (runs `syncfs` without "skipping syncfs"),
# and confirm `strata restore bch_dev2 latest --to /dev/loop3 --yes` refuses the mounted secondary bcachefs member.

# 3. Whole-disk child partition and dm-crypt/LVM holder:
truncate -s 128M /tmp/strata-holder.img
LOOP=$(losetup -fP --show /tmp/strata-holder.img)
sfdisk "$LOOP" <<'EOF'
label: gpt
size=40M, type=L
type=L
EOF
mkfs.ext4 -q "${LOOP}p1"
install -d -m 0755 /mnt/strata-part1 /mnt/strata-crypt
mount "${LOOP}p1" /mnt/strata-part1
printf 'strata-test-pass' | cryptsetup luksFormat --batch-mode "${LOOP}p2" -
printf 'strata-test-pass' | cryptsetup open "${LOOP}p2" strata-crypt -
mkfs.ext4 -q /dev/mapper/strata-crypt
mount /dev/mapper/strata-crypt /mnt/strata-crypt
# Configure device sources `whole_disk` ($LOOP) and `luks_backing` (${LOOP}p2) (and optionally a LUKS-on-LVM LV),
# run backups via strata-open, and inspect `journalctl -u strata-open`:
# - `whole_disk` detects both `/mnt/strata-part1` and `/mnt/strata-crypt`, runs `syncfs` without "skipping syncfs",
#   and logs the crash-consistent warning (`snapshot_consistent = false`).
# - `luks_backing` detects `/mnt/strata-crypt`, runs `syncfs` without "skipping syncfs", and logs the crash-consistent warning.
```

Expected: `btrfs_direct` snapshots cleanly and leaves zero `.strata-file-snap-*` subvolumes; `btrfs_nested` logs the nested-subvolume warning and falls back to live read; `btrfs_dev2`, `bch_dev2`, `whole_disk`, and `luks_backing` invoke `syncfs` on each mounted superblock without logging `"skipping syncfs"` and log the crash-consistent warning; restoring onto either mounted secondary member is refused; and files on a multi-device `btrfs`/`bcachefs` mount containing a USB member are refused.

Latest result: not run yet.

## Windows 11 Enterprise service, AppContainer sandbox, VSS backup, refusals, and restore (Hyper-V Gen 2)

Verifies `strata-svc.exe` and `strata.exe` (`strata-cli`) end-to-end against a reachable NixOS Strata server from a clean `Checkpoint-VM` baseline on a Windows 11 Enterprise Hyper-V Gen 2 VM via PowerShell Direct (`Invoke-Command -VMName`):
1. **Install, ACLs, DPAPI, SCM, and Event Log:** Install binaries under `C:\Program Files\Strata` (grants `ALL APPLICATION PACKAGES` / `S-1-15-2-1` RX by default; `strata.exe service install` also ensures RX for `S-1-15-2-1` on `strata-svc.exe`, or run `icacls "$bin\strata-svc.exe" /grant "*S-1-15-2-1:(RX)"` when testing outside `Program Files`). `strata.exe init` creates `C:\ProgramData\Strata` and `state` with protected DACL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` (`icacls`), wraps the Ed25519 key with `CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN`, `strata.exe service install` registers `MesaStrata` (`LocalSystem`, restart-on-failure) and Event Log source `MesaStrata`, `Start-Service MesaStrata` reaches `Running` only after config/DPAPI/admin-pipe init succeeds, `strata.exe status` responds over `\\.\pipe\strata-svc` (`SYSTEM + Administrators`, non-admin denied), and `Get-WinEvent -FilterHashtable @{ LogName='Application'; ProviderName='MesaStrata' }` records service start/backup events.
2. **Session-0 `LocalService` AppContainer sandbox:** `dumpbin /imports strata-svc.exe` and `dumpbin /imports strata-cli.exe` on the build host list zero `user32.dll`, `gdi32.dll`, or `shell32.dll`; during an active transfer, `--net-child` runs under `NT AUTHORITY\LOCAL SERVICE` (`TokenIsAppContainer=1`, `MesaStrata.NetChild`, only `InternetClient` + `PrivateNetworkClientServer`, cwd `%SystemRoot%\System32`, `BELOW_NORMAL_PRIORITY_CLASS` for backups and normal priority for interactive/control sessions), fails a negative probe opening `C:\ProgramData\Strata\client.key.dpapi` / `\\.\C:`, unblocks `Session` reader/writer threads cleanly via `CancelIoEx` on drop/close without hanging, and terminates immediately when the `KILL_ON_JOB_CLOSE` Job Object closes on `Stop-Service MesaStrata` (leaving zero orphan `strata-svc.exe` processes).
3. **Zero-subprocess refusals:** `strata.exe add` immediately refuses BitLocker-encrypted volumes (both active and Win11 24H2/25H2 clear-key Auto-DE "Waiting for Activation" via WMI + raw `"-FVE-FS-"`), USB/SD/removable-MMC drives, and TCG Opal drives with locking enabled, while permitting internal VHDX SCSI/NVMe NTFS/ReFS and Dynamic-Disk (LDM) volumes (noting LDM as Volume-only).
4. **VSS, exclusions, `$BadClus`, and partition-end backup boot sector:** `strata.exe backup data` creates a `VSS_BT_COPY` (`bBackupBootableSystemState=true`, auto-recovery) shadow copy, skips/zeroes `pagefile.sys` (tolerating `ERROR_FILE_NOT_FOUND`), `swapfile.sys`, `hiberfil.sys`, VSS diff-area, volume-handle `$BadClus:$Bad`, `DumpStack.log.tmp`, `Memory.dmp`, `Windows\Memory.dmp`, `FilesNotToSnapshot`, and sub-64 KiB shared-block slices without corrupting adjacent user clusters, reads the partition-end NTFS backup boot sector via `FSCTL_ALLOW_EXTENDED_DASD_IO` at QD=32 `IoPriorityLow`, and leaves zero leaked shadow copies (`vssadmin list shadows`) on both success and mid-run `Stop-Service`.
5. **Incremental resync & `Discard` propagation:** Deleting and modifying files on the test NTFS volume followed by a second `strata.exe backup data` sends only changed 64 KiB blocks and emits `Discard` for newly unallocated/zeroed clusters.
6. **Full & `--delta` restore onto a strictly larger target volume (including `Role::RestoreOnly`):** Restoring a snapshot both to a strictly larger raw target VHDX volume (`--to E:\ --yes`, e.g. `E:\` > `D:\`, exercising `FSCTL_LOCK_VOLUME` + `FSCTL_DISMOUNT_VOLUME` + post-remount `FSCTL_EXTEND_VOLUME` and rejecting missing `--yes`, unrecognized device paths like `\\?\GLOBALROOT\Device\Harddisk0\DR0`, or `--replace` under `--restore-token`) and incrementally with `--delta --yes` expands `(Get-Volume -DriveLetter E).Size` to the larger target partition capacity, passes `chkdsk E: /scan` with zero errors, and matches source file SHA-256 hashes (plus raw partition-end backup boot sector bytes on equal-size targets), while file-target restores preserve NTFS sparse holes (`FSCTL_SET_SPARSE` / `FSCTL_SET_ZERO_DATA`).
7. **ReFS & standalone FAT32/exFAT fallbacks:** Adding and backing up a ReFS-formatted test VHDX volume falls back cleanly to full-allocated capture if `FSCTL_GET_VOLUME_BITMAP` returns unsupported and restores cleanly. Adding and backing up a standalone FAT32/exFAT test VHDX volume (unsupported by VSS) falls back cleanly to `FSCTL_LOCK_VOLUME` + `resync()` (with busy retry) and restores cleanly.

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

# Step 2: install/start service, verify refusals, NTFS + ReFS + FAT32/exFAT backups, negative restore guards, full/--delta restores, and clean stop/uninstall:
Invoke-VM -ArgumentList @($RestoreToken) -Body {
    param($RestoreToken)

    function Assert-NoVssShadows {
        $shadows = Invoke-Native { vssadmin list shadows }
        if ($shadows -match 'Shadow Copy ID:') { throw "Leaked VSS shadow copy:`n$shadows" }
    }

    Invoke-Native { & "$bin\strata.exe" service install } | Out-Host
    Start-Service MesaStrata
    Invoke-Native { & "$bin\strata.exe" status } | Out-Host
    Get-WinEvent -FilterHashtable @{ LogName='Application'; ProviderName='MesaStrata' } -MaxEvents 5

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
        & "$bin\strata.exe" restore data latest --to '\\?\GLOBALROOT\Device\Harddisk0\DR0' --yes 2>$null; if ($LASTEXITCODE -eq 0) { throw "restore to unrecognized device path unexpectedly succeeded" }
        & "$bin\strata.exe" restore data latest --to E:\ --replace --yes --restore-token $RestoreToken 2>$null; if ($LASTEXITCODE -eq 0) { throw "Role::RestoreOnly --replace unexpectedly succeeded" }
    } finally {
        $ErrorActionPreference = "Stop"
    }

    $dVolSize = (Get-Volume -DriveLetter D).Size
    $ePartSize = (Get-Partition -DriveLetter E).Size
    if ($ePartSize -le ($dVolSize + 1MB)) {
        throw "Attach target VHDX E:\ strictly larger than D:\ (e.g. +100 MiB) to verify FSCTL_EXTEND_VOLUME"
    }

    function Assert-RestoredE {
        Invoke-Native { chkdsk E: /scan } | Out-Host
        $eVolSize = (Get-Volume -DriveLetter E).Size
        if ($eVolSize -le $dVolSize -or $eVolSize -lt ($ePartSize - 1MB)) {
            throw "E:\ filesystem did not extend to target capacity (vol=$eVolSize, source=$dVolSize, part=$ePartSize)"
        }
        if ((Get-FileHash E:\keep.txt -Algorithm SHA256).Hash -ne $hKeep -or
            (Get-FileHash E:\mutated.txt -Algorithm SHA256).Hash -ne $hMut) {
            throw "Restored file SHA-256 mismatch on E:\"
        }
        if (Test-Path E:\discard-me.bin) { throw "Deleted file unexpectedly present on E:\" }
    }

    # Full + --delta restore onto strictly larger target VHDX E:\ (verifies FSCTL_EXTEND_VOLUME):
    Invoke-Native { & "$bin\strata.exe" restore data latest --to E:\ --yes } | Out-Host
    Assert-RestoredE
    Invoke-Native { & "$bin\strata.exe" restore data latest --to E:\ --delta --yes --restore-token $RestoreToken } | Out-Host
    Assert-RestoredE

    # ReFS test VHDX R:\ fallback backup:
    Invoke-Native { & "$bin\strata.exe" add refs_data --volume R:\ --interval 1h } | Out-Host
    Invoke-Native { & "$bin\strata.exe" backup refs_data } | Out-Host
    Assert-NoVssShadows

    # Standalone FAT32/exFAT test VHDX F:\ fallback via FSCTL_LOCK_VOLUME (uncomment when F:\ is attached):
    # Invoke-Native { & "$bin\strata.exe" add fat_data --volume F:\ --interval 1h } | Out-Host
    # Invoke-Native { & "$bin\strata.exe" backup fat_data } | Out-Host

    Stop-Service MesaStrata
    if (Get-Process strata-svc -ErrorAction SilentlyContinue) { throw "Orphan strata-svc process remained after stop" }
    Invoke-Native { & "$bin\strata.exe" service uninstall } | Out-Host
}
# Restore-VMSnapshot -VMName $VM -Name "pre-strata-m3" -Confirm:$false
```

Expected: zero `user32`/`gdi32`/`shell32` imports on `strata-svc.exe` and `strata.exe`; `C:\ProgramData\Strata` non-reparse directory owned by `SYSTEM`/`BUILTIN\Administrators` with protected ACL restricted to `SYSTEM` + `BUILTIN\Administrators`; `MesaStrata` starts/stops cleanly with Event Log entries and zero orphan `--net-child` processes; BitLocker/Auto-DE/USB/Opal volumes refused; NTFS backup + incremental `Discard` + ReFS and standalone FAT32/exFAT (`FSCTL_LOCK_VOLUME`) fallbacks (zero LCN exclusion corruption, `FSCTL_ALLOW_EXTENDED_DASD_IO` tolerated) succeed with zero leaked VSS shadows; negative restore guards reject missing `--yes`, unrecognized device paths like `\\?\GLOBALROOT\Device\Harddisk0\DR0`, and `Role::RestoreOnly --replace`; full and `--delta` restores onto a strictly larger target volume `E:\` expand `(Get-Volume -DriveLetter E).Size` via `FSCTL_EXTEND_VOLUME`, pass `chkdsk E: /scan` with 0 errors, and match file SHA-256 hashes (plus backup boot sector bytes on equal-size targets).

Latest result: not run yet.

## Milestone 4 — `strata-drv` WDK Build, Static Analysis & Hyper-V Gen 2 Kernel Verification

Verifies the hardened C KMDF 1.33+ Volume `UpperFilter` (`drivers/strata-drv`, `strata_drv.sys`) and its end-to-end integration with `strata-svc` (`KernelCbtTracker`, sparse incremental CBT upload, restore suppression/baseline reset, `strata.exe driver status`) on Windows 11 Enterprise x64 with WDK `10.0.26100+` and a checkpointed Hyper-V Gen 2 VM:

1. **WDK build & static analysis gates:** Release|x64 build with `/W4 /WX /KERNEL /guard:cf /Qspectre /CETCOMPAT /INTEGRITYCHECK`, MSVC `/analyze` (PREfast `DriverRecommendedRules.ruleset`, 0 warnings), CodeQL Windows Driver recommended query suite (`microsoft/windows-drivers:windows-driver-suites/recommended.qls`; Static Driver Verifier was retired by Microsoft in WDK `10.0.26100` / VS 2022+ and superseded by `/analyze` + CodeQL), and Desktop primitive INF validation (`infverif /v /h /stampinf strata_drv.inf` and `infverif /v /h x64\Release\strata_drv\strata_drv.inf`; WDK `10.0.26100` removed `/d` — `/h` validates WHQL Desktop drivers, while `/w` Universal fails on class `UpperFilters` as expected for a legacy desktop Volume UpperFilter), explicitly validating `StrataFlushRegistryKey` (`WdfRegistryWdmGetHandle` -> `ZwFlushKey`) at `PASSIVE_LEVEL` with zero C6031/C28193/IRQL/handle findings.
2. **External signing (owner-managed):** `strata_drv.vcxproj` leaves `<SignMode>Off</SignMode>`. Before installing in a test-signing Hyper-V Gen 2 VM (Secure Boot off, `bcdedit /set testsigning on`) or production WHQL/Attestation deployment, sign `strata_drv.sys` and `strata_drv.cat` externally with an owner-managed certificate (`signtool sign /fd sha256 ...`).
3. **Checkpoint, `kdnet` WinDbg, Driver Verifier & safe install order:** Snapshot the VM (`Checkpoint-VM`) before loading the boot-start storage filter, attach `kdnet` WinDbg, install via `pnputil /add-driver ... /install`, enable WDF Verifier (`Wdf\VerifierOn`) and Driver Verifier Code Integrity (`verifier /flags 0x02000000 /driver strata_drv.sys`), verify `Volume\UpperFilters` lists `volsnap` strictly **before** `strata_drv` before rebooting, reboot, and confirm `strata.exe driver status` reports `state: tracking`, `BootStrikeCount: 0` (after `MesaStrata` check-in), and `fsutil bypassio state C:` shows read BypassIO remains enabled.
4. **Functional E2E kernel CBT tests (Hyper-V Gen 2):**
   - **Baseline + incremental CBT + restore:** First `strata.exe backup data` runs `mode=resync` and establishes the CBT epoch baseline; writing 10 MiB across 2 files followed by a second `strata.exe backup data` runs `mode=cbt` with `blocks_sent` reflecting only dirty blocks (~160–200 blocks), restores cleanly to target VHDX `E:\` (exercising `STRATA_ACK_SUPPRESS_START` -> `STRATA_ACK_RESET_BASELINE` before unlock), passes `chkdsk E: /scan`, and matches file SHA-256 hashes byte-for-byte.
   - **Concurrent heavy write stress:** Parallel writes (`diskspd` or multi-job PowerShell writers) across `D:\` during VSS `DoSnapshotSet` + incremental CBT backup produce a clean restore with zero missed writes across the `IOCTL_VOLSNAP_FLUSH_AND_HOLD_WRITES` dual-mark barrier.
   - **TRIM / `Discard` propagation:** Deleting a multi-MiB file and running `Optimize-Volume -DriveLetter D -ReTrim` followed by `strata.exe backup data` runs `mode=cbt` with `blocks_discarded > 0` and zero shadow reads for unallocated clusters.
   - **Exclusion symmetric-difference CBT recovery & sidecar fail-closed:** With an excluded directory (e.g. `exclude_globs = ["Temp\\*"]` or `%TEMP%` via `FilesNotToSnapshot`) on `D:\`, create two non-zero files inside it and run baseline + CBT backup (confirming `C:\ProgramData\Strata\state\exclusions.vol.data.bin` exists); then perform a same-volume NTFS rename moving one file out of the excluded directory and create an unexcluded NTFS hardlink (`fsutil hardlink create`) to the second without writing data clusters, run `strata.exe backup data`, and confirm `mode=cbt` uploads the symmetric-difference blocks so restoring to `E:\` matches both live non-zero SHA-256 hashes (not all zeros). Tampering with or deleting `exclusions.vol.data.bin` (and `exclusions.disk.<source>.<part>.bin` for Disk sources) forces the next backup to fail closed to `mode=resync` before resuming `mode=cbt`.
   - **Live volume extend:** Ensuring ≥256 MiB unallocated space after `D:\` (via host `Resize-VHD` + guest `Update-Disk`) and extending `D:\` online (`Resize-Partition`) reallocates the `NonPagedNx` bitmap via `StrataResizeWorkItem` with zero BSOD/Verifier hits and triggers an automatic self-healing `mode=resync` capturing the grown region; the next backup returns to `mode=cbt`.
   - **Bitmap pool caps (>64 TiB) & live-extend teardown:** Attaching a sparse dynamic VHDX with a >64 TiB volume fails open cleanly (untracked, zero pool exhaustion) under `STRATA_MAX_VOLUME_BITMAP_POOL_BYTES = 256 MiB` / `STRATA_MAX_TOTAL_BITMAP_POOL_BYTES = 512 MiB`, and live-extending an already-tracked volume past 64 TiB tears down and unlinks `ActiveState` cleanly with zero `NonPagedPoolNx` leak under Driver Verifier (`!poolused 2 StCr`).
   - **Idle `IOCTL_STRATA_QUERY_VOLUME` quietness:** Repeated idle `IOCTL_STRATA_QUERY_VOLUME` polls (`strata.exe driver status` / status-pipe polling) while `ResizePending == 0` do not issue `IOCTL_DISK_GET_LENGTH_INFO` down the storage stack (verified via `kdnet` breakpoint on `StrataQueryVolumeLength` or storage stack trace).
   - **Cold reboot (Model 1A):** Rebooting rotates `BootId` and sets `RESYNC_REQUIRED`; the first post-boot backup runs `mode=resync`, and the second post-boot backup runs `mode=cbt`.
   - **3-strike fail-open boot guard, `ZwFlushKey` durability & `DisableTracking` kill switch:** Stopping `MesaStrata` (`Set-Service MesaStrata -StartupType Disabled`) and rebooting 3 times without `IOCTL_STRATA_CHECKIN` trips `STRATA_DRV_FLAG_PASSTHROUGH | STRATA_DRV_FLAG_STRIKE_TRIPPED` cleanly on the 4th boot without stalling boot (note: if `StrataBootReinit` fires before `smss.exe` invokes `NtInitializeRegistry`, `CmFlushKey` returns `STATUS_SUCCESS` while `CmpNoWrite == TRUE` and `NtInitializeRegistry` flushes dirty boot-time `SYSTEM` cells via `CmpDoFlushAll(TRUE)` before Win32 services start; once `NtInitializeRegistry` has completed, `StrataFlushRegistryKey` synchronously flushes `SYSTEM` to disk via `ZwFlushKey`). Re-enabling and starting `MesaStrata` resets `BootStrikeCount` to `0` via `IOCTL_STRATA_CHECKIN` + `ZwFlushKey`; issuing an immediate hard power-off (`Stop-VM -TurnOff`, inside the ~5s Configuration Manager lazy-flush window) right after check-in (or after any post-`NtInitializeRegistry` `BootStrikeCount` / `StoreInvalidatedByPassthrough` update) and booting back up verifies the flushed `SYSTEM` state persisted on disk (`state: tracking`, `BootStrikeCount: 0` rather than regressing to `STRIKE_TRIPPED`). Setting `Parameters\DisableTracking = 1` (`REG_DWORD`) forces passthrough on next boot (`DISABLED_REG`), and clearing it to `0` restores `state: tracking` on the next boot.
5. **Safe uninstall order:** Remove `strata_drv` from `Volume\UpperFilters` **first** (leaving `volsnap` intact), verify removal, disable boot-start loading (`sc.exe config strata_drv start= disabled`) so `winload.efi` skips `strata_drv.sys` on the next boot, reboot so `strata_drv.sys` detaches cleanly, then delete the service (`sc.exe delete strata_drv`) and remove the staged package (`pnputil /delete-driver <oemXX.inf>`).

The Linux dev sandbox has no Windows WDK/MSVC toolchain, PREfast/CodeQL driver rules, Windows kernel, Driver Verifier, or Hyper-V Gen 2 VM.

```powershell
# Part A — On Windows 11 x64 build host (x64 Native Tools Command Prompt in drivers\strata-drv):
msbuild strata_drv.vcxproj /t:Rebuild /p:Configuration=Release /p:Platform=x64 /p:RunCodeAnalysis=true
# WDK 10.0.26100 removed /d; /h validates WHQL Desktop drivers (/w Universal rejects legacy class UpperFilters as expected)
infverif /v /h /stampinf strata_drv.inf
infverif /v /h x64\Release\strata_drv\strata_drv.inf
# Static Driver Verifier (SDV) was retired by Microsoft in WDK 10.0.26100 / VS 2022+ (superseded by /analyze + CodeQL)
codeql database create strata_drv_db --language=cpp --command="msbuild strata_drv.vcxproj /t:Rebuild /p:Configuration=Release /p:Platform=x64 /p:RunCodeAnalysis=false"
codeql database analyze strata_drv_db microsoft/windows-drivers:windows-driver-suites/recommended.qls --format=sarif-latest --output=strata_drv.sarif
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

# B4. 3-strike fail-open guard + ZwFlushKey power-loss durability + DisableTracking kill switch:
Invoke-VM {
    Stop-Service MesaStrata; Set-Service MesaStrata -StartupType Disabled
}
1..4 | ForEach-Object { Restart-StrataVM }
Invoke-VM {
    $drv = Invoke-Native { & "$bin\strata.exe" driver status }; Write-Host $drv
    if ($drv -notmatch 'state:\s+passthrough' -or $drv -notmatch 'STRIKE_TRIPPED') {
        throw "Expected 3-strike passthrough mode: $drv"
    }
    # Check-in resets BootStrikeCount = 0 and flushes SYSTEM via ZwFlushKey before returning:
    Set-Service MesaStrata -StartupType Automatic; Start-Service MesaStrata
    $drvReset = Invoke-Native { & "$bin\strata.exe" driver status }; Write-Host $drvReset
    if ($drvReset -notmatch 'BootStrikeCount:\s+0') {
        throw "Expected BootStrikeCount == 0 after check-in: $drvReset"
    }
}
# Immediate hard power-off inside the ~5s CM lazy-flush window verifies ZwFlushKey persisted SYSTEM:
Stop-VM -Name $VM -TurnOff
Start-VM -Name $VM
Wait-VM -Name $VM -For Heartbeat -Timeout 180
$deadline = (Get-Date).AddSeconds(180)
while ((Get-Date) -lt $deadline) {
    try {
        if (Invoke-Command -VMName $VM -Credential $Cred -ErrorAction Stop -ScriptBlock {
            (Get-Service MesaStrata).Status -eq 'Running'
        }) { break }
    } catch {}
    Start-Sleep -Seconds 2
}
Invoke-VM {
    $drvPostHard = Invoke-Native { & "$bin\strata.exe" driver status }; Write-Host $drvPostHard
    if ($drvPostHard -notmatch 'state:\s+tracking' -or $drvPostHard -notmatch 'BootStrikeCount:\s+0') {
        throw "Expected tracking + BootStrikeCount == 0 after immediate hard power-off: $drvPostHard"
    }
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

# B5. Safe uninstall (strict order: remove from UpperFilters FIRST, verify, disable boot-start, reboot, then delete service & package):
Invoke-VM {
    $path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{71A27CDD-812A-11D0-BEC7-08002BE2092F}'
    $filters = (Get-ItemProperty $path).UpperFilters | Where-Object { $_ -ne 'strata_drv' }
    Set-ItemProperty $path -Name UpperFilters -Value ([string[]]$filters)
    $after = (Get-ItemProperty $path).UpperFilters
    if (($after -contains 'strata_drv') -or -not ($after -contains 'volsnap')) {
        throw "Unsafe UpperFilters state before uninstall: $($after -join ', ')"
    }
    Invoke-Native { sc.exe config strata_drv start= disabled } | Out-Host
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

Expected: zero `/analyze` (`DriverRecommendedRules.ruleset`), CodeQL, and `infverif /v /h` errors (including `StrataFlushRegistryKey` / `ZwFlushKey`); zero Driver Verifier / WDF Verifier / `kdnet` bugchecks across install, CBT incrementals, concurrent write stress, TRIM discard, exclusion symmetric-difference recovery (same-volume rename / hardlink out of excluded paths) and sidecar tamper/delete fail-closed `mode=resync`, live volume extend, >64 TiB bitmap pool cap / live-extend teardown (`!poolused 2 StCr` zero leak), idle `IOCTL_STRATA_QUERY_VOLUME` polls (`ResizePending == 0` issuing zero `IOCTL_DISK_GET_LENGTH_INFO`), cold reboot, 3-strike passthrough, immediate hard power-off after post-`NtInitializeRegistry` `IOCTL_STRATA_CHECKIN` `BootStrikeCount` / `StoreInvalidatedByPassthrough` `ZwFlushKey` persistence, `DisableTracking` kill switch, and safe uninstall; `Volume\UpperFilters` lists `volsnap` before `strata_drv`; read BypassIO remains enabled on `C:`; baseline/post-resize/post-reboot backups self-heal in `mode=resync` and immediately transition to sparse `mode=cbt` with exact restored file hashes and zero `chkdsk` errors.

Latest result: not run yet.

## Milestone 5 — Disk Sources & Unmodified Win11 Setup USB / WinRE Bare-Metal Restore (Hyper-V Gen 2)

Verifies end-to-end Milestone 5 behavior that the Linux dev sandbox cannot execute (Windows MSVC static CRT WinRE build, real Hyper-V Gen 2 hardware/VHDX probing, multi-volume VSS + `strata-drv` CBT coordination, unmodified Windows 11 Setup ISO / WinRE bare-metal recovery, dynamic system disk capture to plain GPT, and NixOS live ISO raw block-device restore):

1. **Static WinRE MSVC build & strict DLL footprint:** Build `strata-restore.exe` with static CRT (`RUSTFLAGS="-C target-feature=+crt-static" cargo build --release -p strata-restore --target x86_64-pc-windows-msvc`) and assert via `dumpbin /imports` that it imports **zero** of `vcruntime*`, `ucrtbase*`, `api-ms-win-crt-*`, `ole32`, `oleaut32`, `userenv`, `crypt32`, `setupapi`, `vssapi`, `virtdisk`, `user32`, `gdi32`, `shell32`, or `rpcrt4` (strictly WinRE-resident `kernel32`, `advapi32`, `ws2_32`, `bcryptprimitives`, `ntdll`, and `api-ms-win-core-synch-*`).
2. **Driver export bundle & non-secret recovery media staging:** Export inbox/third-party storage and NIC drivers (`pnputil /export-driver * D:\recovery\drivers`) and stage `strata-restore.exe` alongside non-secret `recovery.json` (`{ "server", "serverPubkey", "client" }` — zero secrets) on a dedicated recovery VHDX or ISO.
3. **Live Windows 11 Gen 2 VM whole-disk admission, multi-volume VSS + CBT, and offline restore (`strata-svc` / `strata.exe`):**
   - Whole-disk admission refusals (`refusals::check_disk`): reject `USB`/`SD`/`MMC`/`1394`/`ATAPI` disks, TCG Opal locked disks, non-system Dynamic Disks, BitLocker WMI volumes, and raw `-FVE-FS-` partition headers; deduplicate selectors resolving to the same physical disk (`system`, `guid:...`, `drive:0`).
   - `strata add sys --disk system --interval 15m`, gen 1 baseline (`mode=resync`, atomic multi-volume `VssSnapshot::create_set` + ESP/MSR/WinRE locked-volume/raw-disk capture + single-TXG server commit + per-partition `partitionCbt` cursors (`continuityId`/`nextEpochId`) in `schedule.json`), gen 2 incremental (`mode=cbt` on `C:`, checking ESP/MSR/OS/WinRE, zero leaked VSS shadows), and `strata driver status` showing per-partition CBT tracking.
   - Offline `strata restore` guards (`SourceKind` enforcement), `--delta --verify`, single-partition extraction (`strata restore sys latest --partition p3_os --to E:\ --verify --yes`), live-host volume and raw-disk CBT suppression/reset (`strata-restore.exe volume <src> latest --to E:\ --verify --yes` exercising the same `WinVolumeRestoreTarget` + `RestoreTarget::finish_verified` lock -> suppress -> invalidate -> flush -> reset-baseline -> unlock flow as `strata.exe restore`, plus `strata-restore.exe disk --delta --target \\.\PhysicalDriveN` both with and without `--no-bcd` and `strata.exe restore sys <snap> --delta --target \\.\PhysicalDriveN` confirming no `STATUS_DEVICE_BUSY` double-suppression: `WinRawDiskBackend` and `WinVolumeRestoreTarget` acquire `\\.\MesaStrataCbt` suppression guards after volume lock/dismount, reset baseline with a fresh `ContinuityId` strictly after final flush and strictly before volume unlock on clean restore so the next `strata backup` runs `mode=resync` and catches reverted blocks before resuming `mode=cbt`, while Full disk restore or error/cancel drops suppression handles before unlock to raise `STRATA_VOL_FLAG_RESYNC_REQUIRED`), live-host Model 1B volume + raw-disk restore invalidation (with Model 1B enabled and `MesaStrata` stopped after a clean shutdown so boot-loaded `PendingEntries` remain unconsumed, restoring a volume or restoring via `--keep-guids` onto a blank replacement disk or `--delta` onto an offline disk invokes `invalidate_cbt_stores_for_restore()` — running live `STRATA_STORE_ACTION_INVALIDATE`, skipping empty card readers / hot-unplugged removable drives (`ERROR_NO_MEDIA_IN_DRIVE` / `ERROR_DEVICE_REMOVED` / `ERROR_MEDIA_CHANGED`) while failing closed on unexpected `IOCTL_DISK_GET_DRIVE_LAYOUT_EX` discovery errors, pre-checking slot headers read-only so volume/disk restore succeeds cleanly while a read-only `strata browse` VHDX of a disk containing an already-zeroed/`CONSUMED` `StrataCbtStore` is attached, and zeroing strictly `VALID_SHUTDOWN` 4 KiB slot headers in lower-`SlotSeq`-first order with a durable per-slot flush while leaving `CONSUMED` slots untouched and failing closed if a read-only disk carries a live `VALID_SHUTDOWN` slot — strictly before raw writes so arriving/restored volumes retain `STRATA_VOL_FLAG_RESYNC_REQUIRED` + fresh `ContinuityId` and force a full `mode=resync` on the next backup), and live secondary-disk post-restore hardening (`PostRestoreMode::LiveSecondary`, also auto-selected by `strata-restore.exe` via `detect_post_restore_mode()` when `HKLM\SYSTEM\CurrentControlSet\Control\MiniNT` is absent vs `BareMetalWinRe` inside WinRE): passes `bcdboot /d` on GPT restores so the live host UEFI `BootOrder` NVRAM is preserved, verifies on-disk `IOCTL_DISK_GET_PARTITION_INFO_EX` reports `PARTITION_STYLE_GPT` with `GPT_TYPE_ESP` before `DriveSlot::acquire` (rejecting a FAT32 `GPT_TYPE_BASIC_DATA` partition spoofed as ESP), rejects FAT*/`exFAT` and non-`FILE_PERSISTENT_ACLS` `os_vol` / MBR `boot_vol` volumes before temporary drive-letter assignment, and verifies NTFS admin/SYSTEM/`TrustedInstaller` ownership and non-untrusted-write DACLs — including `INHERIT_ONLY_ACE` entries (permitting stock Win11 `CREATOR OWNER:(OI)(CI)(IO)(GA)` on `C:\Windows`, `C:\Windows\System32\config`, `C:\Windows\Boot`, and `\Boot` while rejecting planted untrusted inherit-only write ACEs and excluding individual non-builtin `current_user` write ACEs, tolerating stock `C:\` root `Authenticated Users:(AD)` + inherit-only Modify only on `os_vol`, and on same-volume MBR only when `\Boot`, `\bootmgr`, and when `\Windows\Boot\PCAT\bootnxt` exists `\BOOTNXT` already exist with strict admin ACLs) across all offline hive and `bcdboot` paths before `NtLoadKeyEx` & `bcdboot.exe`.
4. **Bare-metal restore onto a larger blank replacement VHDX (`+10 GiB`) while the original untouched OS VHDX remains attached:**
   - Record the original OS VHDX's primary + backup GPT SHA-256 and Disk GUID before booting WinRE.
   - Boot the unmodified Windows 11 Setup ISO -> `Shift+F10` -> `wpeutil InitializeNetwork` (and `drvload` from the exported driver bundle if a NIC/storage driver is not inbox) -> `strata-restore.exe disks` (verify the WinRE boot medium is flagged `[BOOT MEDIUM - REFUSED]` and refused if targeted) -> `strata-restore.exe disk sys latest --target \\.\PhysicalDriveN --restore-token <token> --verify --yes` (and optionally test the interactive wizard, `--delta --verify`, and an initially `DISK_ATTRIBUTE_OFFLINE` replacement disk verified online strictly after fresh-GUID GPT rewrite so post-restore volume polling/`bcdboot` succeed without colliding with the untouched original disk; note `--verify` runs strictly before writing GPT/MBR tables, Full mode only issues `DeviceDsmAction_Trim` on RZAT-verified granularity-aligned ranges while Delta mode always writes deterministic zeros, and `DriveSlot::acquire` handles WinRE MountMgr races while loading `SYSTEM` via drive letter).
   - Verify WinRE Model 1B volume + cross-disk rollback invalidation: with a `StrataCbtStore` partition on either the OS disk or a separate attached GPT disk (and also repeating with the store disk detached during WinRE restore and re-attached on boot), verify `strata-restore.exe disk` and `strata-restore.exe volume` zero strictly `VALID_SHUTDOWN` 4 KiB slot headers in lower-`SlotSeq`-first order with a per-slot flush (preserving `CONSUMED` slots on external disks and invalidating co-resident stores before linear zeroing) on attached `STRATA_CBT_STORE_TYPE_GUID` GPT partitions (including internal-WinRE boot disks, skipping empty card readers / hot-unplugged removable media while failing closed on unexpected drive-layout errors), and post-restore offline `SYSTEM` processing sets `ControlSet*\Services\strata_drv\Parameters\StoreInvalidatedByPassthrough = 1` (`REG_DWORD`) on existing `Parameters` keys carrying `StorePartitionGuid`, forcing `mode=resync` on the next Windows boot.
   - Verify the co-attached original untouched OS VHDX has the **exact same** primary + backup GPT SHA-256 and Disk GUID (proving zero mutation from fresh-GUID GPT synthesis, offset-matched volume polling, offline `MountedDevices` registry clearing via process-private `NtLoadKeyEx` app hive, and native `bcdboot.exe`).
   - Verify post-restore hardening (`3f65b2b`, updated for CompactOS & process-private app hives): GPT ESP FAT/FAT32 + `GPT_TYPE_ESP` enforcement and `VOLUME_NAME_GUID` containment across `Windows\System32\config\SYSTEM` (+ logs) and `Windows\Boot` before `NtLoadKeyEx`/`bcdboot.exe` (preserving the 7-DLL WinRE footprint); on a CompactOS-enabled Windows 11 volume (`compact /compactos:always`), verify `IO_REPARSE_TAG_WOF` (`0x8000_0017`) with `WOF_PROVIDER_FILE` (`2`) is accepted on regular non-hive files under `\Windows\Boot` and `winload.*`/`winresume.*`, while `WOF_PROVIDER_WIM` (`1`) and all reparse points (including WOF) on directories or `SYSTEM`/`BCD`/`BCD-Template` hives (+ `.LOG*`) remain rejected.
   - Verify process-private offline hive loading, TxR/CLFS companion cleanup, `_HBASE_BLOCK` validation, `HvLE` `.LOG1`/`.LOG2` replay hardening & `REG_LINK` containment (both live Windows 11 `LiveSecondary` and WinRE): `SYSTEM`, `BCD-Template`, and destination `BCD` (both GPT ESP and MBR `\Boot`) sweep all `<stem>.*` and `<stem>{*` companions via `FindExInfoStandard` (classifying both long names and 8.3 `cAlternateFileName` aliases fail-closed by severity, plus unconditional direct verification of `<stem>.LOG`/`.LOG1`/`.LOG2`) — verifying `.LOG`/`.LOG1`/`.LOG2` and other dotted companions as non-reparse with valid ACLs while exclusively unlinking TxR/CLFS companions (`<stem>{*`, `.blf`, `.regtrans-ms`, clearing `FILE_ATTRIBUTE_READONLY` via `FILE_ATTRIBUTE_VALID_SET_FLAGS`-masked `FileBasicInfo`; rejecting any symlink/junction/directory companion) and validating `_HBASE_BLOCK` headers (requiring a clean `_HBASE_BLOCK` checksum, `Sequence1 == Sequence2`, and **zero** `.LOG`/`.LOG1`/`.LOG2` companions on static offline `BCD-Template`, failing closed immediately on corrupt checksum or mismatched sequence on `SYSTEM` or `BCD` whenever no `.LOG`/`.LOG1`/`.LOG2` companion exists, rejecting `(Major, Minor) >= (1, 6)` differencing/layered hives, gating `has_pending_txr()` on valid checksum, strictly rejecting pending KTM/TxR `GuidSignature=="rmtm" && (Flags & 1) != 0` on static offline `BCD-Template` while warning-and-continuing on live-captured `SYSTEM` and `BCD` after purging all TxR/CLFS companions so `bcdboot.exe` / `CmpStartRMLog` mounts cleanly without untrusted CLFS logs on both Gen 1 live `BCD` and Gen 2+ live VSS `SYSTEM` with stale Setup/DISM/`bcdboot` `SYSTEM{*}` files, and confirming clean flushed `Sequence1 == Sequence2` + checksum on `SYSTEM` followed by unlinking all `SYSTEM.{LOG,LOG1,LOG2}` companions after `MountedDevices` clear); `SYSTEM` loads under `\Registry\A\{GUID}` via `NtLoadKeyEx(REG_APP_HIVE | REG_PROCESS_PRIVATE | REG_HIVE_NO_RM)` with `RegFlushKey` + synchronous wait on the `CMHIVE` unload event (preserving existing `SYSTEM` `sk` descriptors and preventing `ERROR_SHARING_VIOLATION` in `bcdboot.exe` / `DriveSlot` drop); `BCD-Template` and log-free clean destination `BCD` load strictly read-only (`REG_APP_HIVE_OPEN_READ_ONLY`, creating zero `.LOG1`/`.LOG2` files), while any destination `BCD` with a dirty header **or** any `.LOG`/`.LOG1`/`.LOG2` companion (including a clean primary `BCD` accompanied by a Windows 11 `HvLE` `Seq = N + 1` `.LOG1`/`.LOG2` containing a `REG_LINK`) loads RW once under `REG_HIVE_NO_RM` to replay logs, scan the replayed state for `REG_LINK`, flush cleanly, re-verify clean `_HBASE_BLOCK` checksum + `Sequence1 == Sequence2`, and unlink all `BCD.{LOG,LOG1,LOG2}` companions before `bcdboot.exe` runs (and stray `BCD.LOG*` without a primary `BCD` are unlinked); zero subkeys are exposed under global `HKLM` while hives are loaded (unprivileged `RegNotifyChangeKeyValue` / `RegOpenKeyExW` cannot observe or pin the hive); and a crafted offline `SYSTEM`, `BCD`, `BCD.LOG1` (`HvLE`), or `BCD-Template` hive with a `REG_LINK` on the root key, `MountedDevices`, or `bcdboot.exe`-consulted subkeys (`Select` / `ControlSet*\Control\...`) pointing to a canary key under `HKLM\SOFTWARE` is rejected during single-component `REG_OPTION_OPEN_LINK` verification without modifying any canary values.
   - Detach the old OS VHDX and Setup ISO, boot the restored VHDX standalone in Hyper-V Gen 2, and verify `C:` mounts cleanly (`MountedDevices` cleared), marker test files and `chkdsk C: /scan` pass with zero errors, the extra `+10 GiB` appears as clean unallocated space after the restored partitions, and the next `strata backup sys` performs a Model 1A `resync` followed by `cbt` on the subsequent backup.
5. **Dynamic system disk capture -> plain GPT restore, BIOS/MBR bootstrap preservation & NixOS live ISO secondary fallback:**
   - Capture a Windows 11 Gen 2 VM whose system disk was converted to Dynamic (LDM), verify `probe_disk_layout` synthesizes a clean plain-GPT layout (while refusing dynamic MBR disks, and refusing a mirrored/spanned dynamic system disk whose sibling partner disk is Opal-locked or USB-attached consistently with `strata add --volume C:`), restore onto a blank VHDX via `strata-restore.exe`, and boot cleanly as a plain Basic GPT Windows 11 system. (For legacy BIOS/MBR disks, verify 440-byte LBA-0 bootstrap code round-trips via `mbrBootCodeHex`.)
   - On a Linux host / NixOS live ISO with an offline VHDX/raw target block device (`/dev/sdX`), verify `strata-restore disks` flags mounted/boot disks `[BOOT MEDIUM - REFUSED]`, run `strata-restore disk sys latest --target /dev/sdX --verify --yes` (`O_RDWR | O_EXCL`, logical-sector-aligned `BLKZEROOUT` + `BLKRRPART`, printing WinRE `bcdboot` repair guidance) and both `strata-restore volume` and `strata restore <src> <snap> --to /dev/<part> --yes` (omitting `--yes` prompts for confirmation before overwriting an existing file or raw block device) against a Windows partition on a disk carrying a sibling or cross-disk `StrataCbtStore` partition (verifying strictly `VALID_SHUTDOWN` 4 KiB slot headers are zeroed lower-`SlotSeq`-first with per-slot `fsync` while preserving `CONSUMED` slots without colliding with same-disk volume `O_EXCL`, failing closed on corrupt `0xEE` GPT discovery, forcing `mode=resync` on next Windows boot), complete `bcdboot` from WinRE if needed, and boot the restored disk cleanly in Hyper-V Gen 2.

```powershell
# Step 1 — On Windows 11 x64 build host (x64 Native Tools Command Prompt):
# Build static-CRT WinRE strata-restore.exe and assert zero forbidden DLL imports:
$env:RUSTFLAGS = "-C target-feature=+crt-static"
cargo build --release -p strata-restore --target x86_64-pc-windows-msvc
Remove-Item Env:\RUSTFLAGS

$imp = dumpbin /imports .\target\x86_64-pc-windows-msvc\release\strata-restore.exe
if ($LASTEXITCODE -ne 0) { throw "dumpbin failed ($LASTEXITCODE)" }
$bad = $imp | Select-String -Pattern "vcruntime|ucrtbase|api-ms-win-crt|ole32|oleaut32|userenv|crypt32|setupapi|vssapi|virtdisk|user32|gdi32|shell32|rpcrt4"
if ($bad) { throw "Forbidden WinRE DLL import in strata-restore.exe:`n$bad" }
$imp | Select-String -Pattern "\.dll"

# Step 2 — Stage non-secret recovery media on a dedicated recovery VHDX (mounted as D:\ inside VM):
# Inside live Windows 11 Gen 2 VM (elevated PowerShell):
New-Item -ItemType Directory -Force D:\recovery\drivers | Out-Null
pnputil /export-driver * D:\recovery\drivers
Copy-Item "C:\Program Files\Strata\strata-restore.exe" D:\recovery\strata-restore.exe
@{
    server       = $Server        # e.g. "192.168.100.1:7420"
    serverPubkey = $ServerPubKey  # e.g. "ed25519:..."
    client       = "win11-hv"
} | ConvertTo-Json | Set-Content -Encoding Ascii D:\recovery\recovery.json

# Step 3 — Live Windows 11 Gen 2 VM whole-disk backup (Gen 1 resync + Gen 2 CBT):
$bin = "C:\Program Files\Strata"
Set-Content C:\strata-m5-marker.txt "m5-gen1-baseline"
& "$bin\strata.exe" add sys --disk system --interval 15m
& "$bin\strata.exe" status
& "$bin\strata.exe" backup sys              # Gen 1: mode=resync across ESP/MSR/C:/WinRE
& "$bin\strata.exe" driver status           # Confirm C: STATE=tracking
Add-Content C:\strata-m5-marker.txt "m5-gen2-cbt-delta"
& "$bin\strata.exe" backup sys              # Gen 2: mode=cbt on C:, zero leaked VSS shadows
vssadmin list shadows                       # Expect no leaked MesaStrata shadow copies

# Optional single-partition extraction check onto a spare NTFS volume E:\:
# & "$bin\strata.exe" restore sys latest --partition p3_os --to E:\ --verify --yes

# Step 4a — On Hyper-V host before WinRE boot:
# 1. Shut down $VM cleanly, record original OS VHDX primary + backup GPT hashes & Disk GUID:
Stop-VM -Name $VM
if (-not ('StrataRawDisk' -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class StrataRawDisk {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition,
        uint dwFlagsAndAttributes, IntPtr hTemplateFile);
    public static SafeFileHandle OpenRead(string path) {
        var h = CreateFileW(path, 0x80000000u, 0x7u, IntPtr.Zero, 3u, 0u, IntPtr.Zero);
        if (h.IsInvalid) { h.Dispose(); throw new Win32Exception(Marshal.GetLastWin32Error()); }
        return h;
    }
}
"@
}
function Get-VhdxGptFingerprint([string]$Path) {
    function Read-Exact([IO.Stream]$Stream, [int]$Len) {
        $buf = New-Object byte[] $Len
        $off = 0
        while ($off -lt $Len) {
            $n = $Stream.Read($buf, $off, $Len - $off)
            if ($n -le 0) { throw "Unexpected EOF reading raw disk ($off/$Len bytes)" }
            $off += $n
        }
        ,$buf
    }
    $disk = Mount-VHD -Path $Path -ReadOnly -PassThru | Get-Disk
    try {
        $ss = [int64]$disk.LogicalSectorSize
        $arrSec = [int64][math]::Ceiling(16384 / $ss)
        $headLen = (2 + $arrSec) * $ss
        $tailLen = (1 + $arrSec) * $ss
        $rawPath = "\\.\PhysicalDrive$($disk.Number)"
        $sfh = [StrataRawDisk]::OpenRead($rawPath)
        $fs = $null
        try {
            $fs = New-Object IO.FileStream($sfh, [IO.FileAccess]::Read)
            $head = Read-Exact $fs ([int]$headLen)
            [void]$fs.Seek([int64]$disk.Size - $tailLen, [IO.SeekOrigin]::Begin)
            $tail = Read-Exact $fs ([int]$tailLen)
        } finally {
            if ($fs) { $fs.Dispose() } else { $sfh.Dispose() }
        }
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $headHash = [BitConverter]::ToString($sha.ComputeHash($head)).Replace("-", "")
            $tailHash = [BitConverter]::ToString($sha.ComputeHash($tail)).Replace("-", "")
        } finally { $sha.Dispose() }
        [pscustomobject]@{ Guid = $disk.Guid; HeadSha256 = $headHash; TailSha256 = $tailHash; Size = $disk.Size }
    } finally { Dismount-VHD -Path $Path }
}
$origBefore = Get-VhdxGptFingerprint $OrigOsVhdx
# 2. Create a blank replacement VHDX (+10 GiB larger than original) and attach BOTH
#    original OS VHDX + blank replacement VHDX + recovery VHDX + unmodified Win11 Setup ISO:
New-VHD -Path $TargetVhdx -SizeBytes ($origBefore.Size + 10GB) -Dynamic
Add-VMHardDiskDrive -VMName $VM -Path $TargetVhdx
$dvd = Add-VMDvdDrive -VMName $VM -Path $Win11SetupIso -Passthru
Set-VMFirmware -VMName $VM -FirstBootDevice $dvd
Start-VM -Name $VM
```

```cmd
:: Step 4b — On the NixOS server, mint an ephemeral Role::RestoreOnly token:
::   strata-server restore-token win11-hv --ttl 30m
::
:: Inside unmodified Windows 11 Setup ISO -> press Shift+F10 to open cmd.exe:
:: Note: drive letters often shift in WinRE/Setup ISO (e.g. recovery VHDX may mount on
:: E:\ or F:\ rather than D:\); check with `echo list volume | diskpart` and adjust below.
wpeutil InitializeNetwork
:: Load storage/NIC drivers only if not already inbox in WinPE:
:: drvload D:\recovery\drivers\<inf_dir>\<driver>.inf

D:\recovery\strata-restore.exe disks
:: Identify the blank +10 GiB replacement disk (e.g. \\.\PhysicalDrive2) and verify that
:: the recovery VHDX hosting `strata-restore.exe` (and any WinRE RAM-disk source USB) is
:: tagged [BOOT MEDIUM - REFUSED] (the ISO CD-ROM itself does not appear as a PhysicalDrive).

D:\recovery\strata-restore.exe disk sys latest ^
    --target \\.\PhysicalDrive2 ^
    --restore-token <TOKEN> ^
    --verify --yes
:: (Also verify interactive wizard defaults by running `D:\recovery\strata-restore.exe`
::  with no arguments, and `--delta --verify` rollback after mutating a test sector.)
wpeutil shutdown
```

```powershell
# Step 4c — On Hyper-V host after WinRE shutdown:
# Assert the co-attached original OS VHDX was NOT mutated (identical Disk GUID + GPT SHA-256):
$origAfter = Get-VhdxGptFingerprint $OrigOsVhdx
if ($origAfter.Guid -ne $origBefore.Guid -or
    $origAfter.HeadSha256 -ne $origBefore.HeadSha256 -or
    $origAfter.TailSha256 -ne $origBefore.TailSha256) {
    throw "Original untouched OS VHDX changed! Before=$origBefore After=$origAfter"
}

# Detach original OS VHDX + Setup ISO, boot the restored replacement VHDX standalone:
Get-VMHardDiskDrive -VMName $VM | Where-Object Path -eq $OrigOsVhdx | Remove-VMHardDiskDrive
Get-VMDvdDrive -VMName $VM | Set-VMDvdDrive -Path $null
Set-VMFirmware -VMName $VM -FirstBootDevice (Get-VMHardDiskDrive -VMName $VM | Where-Object Path -eq $TargetVhdx)
Start-VM -Name $VM

# Inside the booted restored Windows 11 Gen 2 VM:
Get-Content C:\strata-m5-marker.txt         # Expect both baseline + gen2-cbt-delta lines
chkdsk C: /scan                             # Expect 0 errors
$osDisk = (Get-Partition -DriveLetter C).DiskNumber
Get-Disk $osDisk | Select-Object Number, PartitionStyle, Size, AllocatedSize, LargestFreeExtent
# Expect LargestFreeExtent >= ~10 GiB of clean unallocated space after the restored partitions.
# Note: when `p4_winre` sits immediately after `C:`, `Get-PartitionSupportedSize -DriveLetter C`
# shows no contiguous growth until `p4_winre` is moved/recreated at the end of the disk.
Get-PartitionSupportedSize -DriveLetter C
& "C:\Program Files\Strata\strata.exe" backup sys  # Post-restore Model 1A: mode=resync
& "C:\Program Files\Strata\strata.exe" backup sys  # Next backup: returns cleanly to mode=cbt
```

```sh
# Step 5 (Secondary Fallback — NixOS Live ISO / Linux raw block device restore):
# Attach blank target disk (/dev/sdX) to a NixOS live ISO / Linux host carrying strata-restore:
strata-restore disks
# Verify live/boot root disk is marked [BOOT MEDIUM - REFUSED].
strata-restore disk sys latest \
    --server "$SERVER" --server-pubkey "$SERVER_PUBKEY" --client win11-hv \
    --restore-token "$TOKEN" --target /dev/sdX --verify --yes
# Note the printed post-restore WinRE `bcdboot` hint; if moving to new firmware/disk layout,
# boot WinRE once to run `bcdboot C:\Windows /s S: /f UEFI`, then boot restored disk in Hyper-V Gen 2.
```

Expected: static MSVC `strata-restore.exe` has zero forbidden CRT/COM/GUI DLL imports; `strata add sys --disk system` enforces all refusals (including rejecting a mirrored dynamic system disk whose mirror partner is Opal-locked or USB-attached consistently with `strata add --volume C:`) and completes gen 1 `resync` + gen 2 `cbt` with zero leaked VSS shadows; unmodified Win11 Setup ISO restores onto the `+10 GiB` replacement VHDX with `--verify` passing while leaving the co-attached original OS VHDX's Disk GUID and primary/backup GPT hashes byte-for-byte identical; the restored VHDX boots cleanly in Hyper-V Gen 2 with `C:` mounted, intact marker files, `chkdsk C: /scan` clean, `~10 GiB` unallocated space, and post-restore `resync` -> `cbt` transition; dynamic system disk restores cleanly to plain GPT and boots; and NixOS live ISO fallback restores cleanly to a raw Linux block device.

Latest result: not run yet.

## Milestone 6 — Windows Desktop UI (`strata-ui`), MSI Packaging & Decoupled Driver Lifecycle (Hyper-V Gen 2)

Verifies the complete Windows desktop UX, Standby service mode, read-only status pipe security, live progress, recovery bundle export, userspace-only WiX v5/v6 MSI packaging, zero-reboot live userspace upgrades with an active kernel CBT filter, and decoupled boot-safe driver install/uninstall scripts on a Windows 11 Enterprise Hyper-V Gen 2 VM:

1. **Reproducible MSVC + WiX MSI build & import checks:** `packaging\windows\Build-WindowsRelease.ps1` builds all four Windows release binaries (`strata-svc.exe`, `strata-cli.exe` staged as `strata.exe`, `strata-ui.exe`, and `strata-restore.exe`) with static CRT (`RUSTFLAGS="-C target-feature=+crt-static"`, eliminating any `VCRUNTIME140.dll` redistributable dependency on clean Windows 11 VMs) in a single `target` directory, discovers `dumpbin.exe` via `PATH` or `vswhere.exe` to assert DLL imports (zero `vcruntime*`/`ucrtbase*`/`api-ms-win-crt-*` across all four binaries; zero `user32`/`gdi32`/`shell32` on `strata-svc.exe`/`strata-cli.exe`; zero CRT/COM/WMI/AppContainer/GUI DLLs on `strata-restore.exe`), and drives `dotnet build packaging\windows\MesaStrata.wixproj` (auto-restoring `WixToolset.Sdk` and `WixToolset.Util.wixext` via NuGet) to emit `MesaStrata-0.1.0-x64.msi` and `MesaStrata-0.1.1-x64.msi` (`-SkipBuild`) with zero ICE errors.
2. **Fresh silent userspace-only MSI install, Standby mode & fail-closed corrupt config:** `msiexec /i MesaStrata-0.1.0-x64.msi /qn /l*v ...` exits `0` (zero reboot), starts `MesaStrata` in unconfigured Standby mode (checking in with `strata-drv` for `BootStrikeCount: 0`, opening both `\\.\pipe\strata-svc` and `\\.\pipe\strata-svc-status`, and reporting `"configured": false` via `strata.exe status --json`), registers Application Event Log source `MesaStrata` (`TypesSupported=7`, `EventMessageFile`), appends `C:\Program Files\Strata\` to Machine `PATH`, preserves `ALL APPLICATION PACKAGES` (`S-1-15-2-1`) RX on `strata-svc.exe`, stages `StrataDriverCommon.ps1` alongside `Install-StrataDriver.ps1` and `Uninstall-StrataDriver.ps1` under `C:\Program Files\Strata\scripts\`, installs Start Menu shortcut `MesaStrata.lnk` (`--open`) and `HKLM\...\Run\MesaStrataTray` (`--tray`), and makes **zero** changes to `Volume\UpperFilters` or `strata_drv`. Running `strata.exe init ...` emits only the Ed25519 public key on stdout, auto-reloads `MesaStrata` (`"configured": true` without restarting the service), whereas starting `MesaStrata` with an existing invalid `config.json` or missing/corrupt `client.key.dpapi` fails loudly.
   - Verify Standby hardening, strict protected-file DACLs & Event Viewer rendering: `C:\ProgramData\Strata` is already locked with protected `SYSTEM`+`Administrators` DACL in Standby mode (`icacls C:\ProgramData\Strata`), `dpapi.rs` (`verify_handle_strict_admin_dacl(..., u32::MAX)` + `volume_has_persistent_acls`) fails closed if `client.key.dpapi`, `config.json`, `schedule.json`, `extents-*.bin`, `exclusions.*.bin`, or their protected directories carry any untrusted ACE (e.g., `Users:(R)` or `Authenticated Users:(M)`) or reside on a non-ACL (`exFAT`) volume (with `daemon.rs` also ACL-locking a separate `keyFile` parent dir on startup/reload), and `Get-WinEvent -FilterHashtable @{ LogName='Application'; ProviderName='MesaStrata' }` / Event Viewer renders event text cleanly via embedded `RT_MESSAGETABLE` (IDs `1000`/`2000`/`3000`) without *"The description for Event ID ... cannot be found"*.
3. **Live userspace upgrade with active `strata_drv` and running `strata-ui.exe`:** After installing signed `strata_drv` via `Install-StrataDriver.ps1`, rebooting once, enrolling/adding volume `D:` (`data`), running baseline `mode=resync`, and launching `strata-ui.exe --tray`, upgrading silently to `MesaStrata-0.1.1-x64.msi` exits `0` (zero reboot), closes and replaces `strata-ui.exe` via `util:CloseApplication` (graceful `WM_CLOSE`/`WM_ENDSESSION` on same-session interactive upgrades; deferred `TerminateProcess="0"` fallback / Restart Manager on Session 0 silent upgrades), leaves `BootId` unchanged and `strata_drv` in `tracking`, preserves `C:\ProgramData\Strata`, and runs the next `strata backup data` in `mode=cbt`.
4. **Read-only status pipe ACL, live progress, Desktop UI (`strata-ui.exe`) isolation & UAC elevation:**
   - **Standard non-admin user (`IU`):**
     - `\\.\pipe\strata-svc` fails with `ERROR_ACCESS_DENIED`, while `\\.\pipe\strata-svc-status` allows client read/write (`0x0012019B`) for `Status`/`DriverStatus`/`RecentEvents`, rejects `RunBackup`/`ReloadConfig`/`ListSources`/`ListSnapshots` with `CliResp::Err`, denies non-admin `CreateNamedPipeW(L"\\\\.\\pipe\\strata-svc-status", ...)` with `ERROR_ACCESS_DENIED` (`0x0004` `FILE_CREATE_PIPE_INSTANCE` omitted), and drops silent idle connections cleanly after the 2-second deadline without leaking slots.
     - Launching `strata-ui.exe --open` triggers zero UAC prompt, exchanges `GET /auth?token=...` for `303 Location: /s/<path_scope>/` with cookie `strata_session_<port>; HttpOnly; SameSite=Strict; Path=/s/<path_scope>/`, and loads live status over `\\.\pipe\strata-svc-status`; probing its bound `127.0.0.1:<port>` confirms wrong `Host` (`403`) and unauthenticated `GET /api/state` / `POST /api/backup` (`401`) rejections (authenticated `X-Strata-Csrf`, `Origin`, and `Sec-Fetch-Site` `403` enforcement is covered in `strata-ui` automated tests and can also be probed against `/s/<path_scope>/api/backup` after `/auth`, while bare `/api/backup` returns `404` when authenticated).
     - Clicking `Open Admin Mode` and approving Over-The-Shoulder (OTS) UAC with a separate Administrator account fails closed up front before binding a loopback server or registering a tray icon: displays a modal error dialog (`MessageBoxW`) and exits immediately non-zero, leaving zero resident elevated `strata-ui.exe` process, tray icon, or loopback listener (and launching elevated `strata-ui.exe --tray` under OTS UAC exits immediately non-zero without a dialog, tray icon, or listener).
   - **Split-token Administrator desktop session (medium-integrity interactive user):**
     - Clicking `Open Admin Mode` / `Back Up Now` while the medium-integrity `strata-ui.exe` tray/dashboard is already running elevates via UAC, launches the Admin Mode browser at Medium integrity via `explorer.exe` parent-process de-elevation (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`, never an elevated High-integrity browser), and runs both Standard and Admin Mode sessions concurrently without clobbering the standard instance's single-instance mutex or loopback session state. During an active multi-GiB volume or disk backup, `strata.exe status [--json]` and the dashboard report live `progress` phases (`preparing`, `snapshotting`, `scanning`, `uploading`, `committing`, plus `active_partition` for disk backups) and clear `progress` to `null` upon completion/error; `strata.exe driver status --json` matches `strata.exe driver status` text output.
   - **Non-split Administrator session (`RID 500` / `EnableLUA=0`):**
     - Signing in as the built-in non-split Administrator (`FilterAdministratorToken=0`) or with `EnableLUA=0` (both `strata-ui.exe` and `explorer.exe` holding `TokenElevationTypeDefault` at High IL): `strata-ui.exe --tray` logon autostart succeeds against High-IL `explorer.exe` and retries transient missing `GetShellWindow()` for up to 15s (`250ms` poll), while `strata-ui.exe --open` fails closed immediately when `GetShellWindow()` is absent (and cross-user OTS SID mismatches still fail closed immediately on both `--tray` and `--open`).
    - **Idle status-pipe polling & sleeping sibling HDDs:**
      - Leaving `strata-ui.exe --tray` / dashboard polling `\\.\pipe\strata-svc-status` while a secondary configured HDD source is idle/spun down keeps `DriverTopologyCache` and stale-while-revalidate `DriverStatusCache` (`10s` background refresh) fresh and answers within the 2s pipe deadline without re-probing or waking sleeping sibling HDDs (and running a backup on one source invalidates only that source's cached topology entry).
    - **Bounded `GET /api/snapshots` & non-starving `/api/state`:**
      - In Admin Mode against a blackholed/unreachable server, `GET /api/snapshots` terminates the AppContainer `--net-child` (via its `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Object) and returns within ~30s, releasing the `MAX_CONCURRENT_CLI` slot cleanly, while overlapping dashboard clicks abort prior requests (`AbortController`) and `ConnSemaphore(2)` returns `503` when saturated without ever starving `/api/state` or controls.
5. **Recovery export, Ctrl-C/tray-exit/orphan cleanup, strict 2-phase driver uninstall & clean MSI uninstall:** `strata.exe export-recovery --to C:\ProgramData\Strata\out` and `--to C:\Windows\System32\out` are refused (non-zero exit), as are an untrusted standard-user-owned intermediate junction (`mklink /J C:\Users\<stduser>\exp-junc E:\RealExport` -> `--to C:\Users\<stduser>\exp-junc\out`), an admin-owned junction pointing into `C:\ProgramData\Strata` or `C:\Windows\System32`, a pre-existing junction/symlink at `<dest>` or `<dest>\drivers`, and a pre-planted child junction inside `<dest>\drivers\<oem_pkg>` (never followed). Valid `strata export-recovery --to E:\StrataRecovery` pins `E:\StrataRecovery` and `E:\StrataRecovery\drivers` with non-`FILE_SHARE_DELETE` `VerifiedDir` handles, stages sibling `strata-restore.exe` and non-secret `recovery.json` (zero `client.key.dpapi`, auto-loaded by `E:\StrataRecovery\strata-restore.exe`) purely handle-relative, runs `%SystemRoot%\System32\pnputil.exe /export-driver *` (assigned to a `KILL_ON_JOB_CLOSE` Job Object with a 600s wall-clock timeout) into an admin-only `%ProgramData%\Strata\export-tmp\export-<pid>-*` staging directory (`PROTECTED_DIR_SDDL`, removed handle-relative on exit; tolerating exit code `259` when no OEM drivers exist), and recursively copies non-reparse regular driver files into `E:\StrataRecovery\drivers` handle-relative. Pressing Ctrl-C / closing the console during `pnputil.exe` or driver staging, or triggering elevated tray `Exit` / MSI upgrade `WM_CLOSE` mid-export, cancels `export_recovery_bundle`, terminates `pnputil.exe` cleanly via Job Object / cancel, and removes the staging directory via `StagingDirGuard`; any hard-killed orphan `export-<pid>-*` directory (from a dead PID and not pinned) is swept cleanly on next `MesaStrata` service startup or next `export-recovery` run. `Uninstall-StrataDriver.ps1` Phase 1 strips only `strata_drv` from `Volume\UpperFilters`, verifies `volsnap` remains, disables boot-start loading (`sc.exe config strata_drv start= disabled`) so `winload.efi` skips `strata_drv.sys` after reboot, exits `3010`, and refuses pre-reboot service stop/deletion (verified by asserting pre-reboot `-Finalize` exits `1`); post-reboot `-Finalize` exits `0` and deletes `strata_drv` service (`sc.exe query` -> `1060`) and all `strata_drv.inf` `oem*.inf` driver store entries. Finally, with `strata-ui.exe --tray` running, `msiexec /x ... /qn` closes `strata-ui.exe` before `RemoveFiles` and exits `0` (not `3010`), cleanly removing `C:\Program Files\Strata` (including `strata-ui.exe` and `scripts\StrataDriverCommon.ps1`), `MesaStrata` service, Start Menu shortcut, `MesaStrataTray`, Event Log source `MesaStrata`, and Machine `PATH` entry, while preserving `C:\ProgramData\Strata` and leaving `Volume\UpperFilters` and `strata_drv` untouched.

The Linux dev sandbox has no Windows MSVC/WiX toolchain, `msiexec.exe`, named-pipe kernel DACLs, DPAPI, Win32 desktop session/tray/UAC, `pnputil.exe`, or Hyper-V Gen 2 VM.

```powershell
# Part A — On Windows 11 x64 build host (MSVC C++ x64 build tools + .NET SDK;
# MesaStrata.wixproj auto-restores WixToolset.Sdk and WixToolset.Util.wixext via NuGet, no manual wix extension install needed):
.\packaging\windows\Build-WindowsRelease.ps1 -Version 0.1.0 -OutDir .\dist
.\packaging\windows\Build-WindowsRelease.ps1 -Version 0.1.1 -OutDir .\dist -SkipBuild

# Part B — On Hyper-V host (reuses Invoke-VM and Restart-StrataVM defined in Milestone 4 above;
# stage dist\MesaStrata-0.1.{0,1}-x64.msi into C:\StrataMsi and signed strata_drv.* into C:\StrataDrv inside $VM):
Checkpoint-VM -Name $VM -SnapshotName "pre-strata-m6"

# B1. Fresh silent userspace-only MSI install (zero driver / UpperFilters / reboot impact):
Invoke-VM {
    $volClass = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{71A27CDD-812A-11D0-BEC7-08002BE2092F}'
    $filtersBefore = @((Get-ItemProperty $volClass).UpperFilters)

    $p = Start-Process msiexec.exe -ArgumentList '/i','C:\StrataMsi\MesaStrata-0.1.0-x64.msi','/qn','/l*v','C:\Windows\Temp\strata-m6-install.log' -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Fresh MSI install failed or requested reboot (exit=$($p.ExitCode))" }

    if ((Get-Service MesaStrata).Status -ne 'Running') { throw "MesaStrata service not running in Standby mode" }
    $st = (Invoke-Native { & "$bin\strata.exe" status --json }) | ConvertFrom-Json
    if ($st.service.configured -ne $false) { throw "Expected unconfigured Standby mode after fresh install" }

    $ev = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\MesaStrata'
    if ($ev.TypesSupported -ne 7 -or $ev.EventMessageFile -notlike '*strata-svc.exe') { throw "Invalid EventLog registration" }
    $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    if ($machinePath -notlike '*C:\Program Files\Strata*') { throw "Machine PATH missing C:\Program Files\Strata" }
    $acl = Invoke-Native { icacls "$bin\strata-svc.exe" }
    if ($acl -notmatch 'ALL APPLICATION PACKAGES|S-1-15-2-1') { throw "Missing S-1-15-2-1 RX ACE on strata-svc.exe" }
    foreach ($script in @('StrataDriverCommon.ps1', 'Install-StrataDriver.ps1', 'Uninstall-StrataDriver.ps1')) {
        if (-not (Test-Path "$bin\scripts\$script")) { throw "Missing packaged script: $script" }
    }
    if (-not (Test-Path 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\MesaStrata\MesaStrata.lnk')) { throw "Missing Start Menu shortcut" }
    $runVal = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run').MesaStrataTray
    if ($runVal -notlike '*strata-ui.exe*--tray*') { throw "Unexpected MesaStrataTray Run value: $runVal" }

    $filtersAfter = @((Get-ItemProperty $volClass).UpperFilters)
    if (($filtersAfter -join ',') -ne ($filtersBefore -join ',')) { throw "Userspace MSI unexpectedly mutated UpperFilters" }
    Invoke-Native { sc.exe query strata_drv } -OkCodes @(1060) | Out-Null
}

# B2. Decoupled driver install + service enrollment + baseline backup:
Invoke-VM {
    Invoke-Native { powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$bin\scripts\Install-StrataDriver.ps1" -DriverDir 'C:\StrataDrv' -AllowTestSigned } -OkCodes @(3010) | Out-Host
}
Restart-StrataVM
$pub = Invoke-VM -ArgumentList @($Server, $ServerPubKey) -Body {
    param($Server, $ServerPubKey)
    (Invoke-Native { & "$bin\strata.exe" init --server $Server --server-pubkey $ServerPubKey --name win11-hv }).Trim()
}
Write-Host "Enroll client pubkey for 'win11-hv' on the NixOS server before continuing: $pub"

Invoke-VM {
    $st = (Invoke-Native { & "$bin\strata.exe" status --json }) | ConvertFrom-Json
    if ($st.service.configured -ne $true) { throw "Expected automatic Standby reload after strata init" }
    Invoke-Native { & "$bin\strata.exe" add data --volume D:\ --interval 15m } | Out-Host
    $b1 = Invoke-Native { & "$bin\strata.exe" backup data }; Write-Host $b1
    if ($b1 -notmatch 'mode=resync') { throw "Expected baseline resync: $b1" }
}

# B3. Live userspace upgrade (0.1.0 -> 0.1.1) while strata_drv is tracking and strata-ui.exe is running:
# Note: PowerShell Direct runs in Session 0, so util:CloseApplication exercises its deferred TerminateProcess="0"
# fallback against the interactive-session strata-ui.exe; same-session interactive upgrades close via WM_CLOSE/WM_ENDSESSION.
$bootIdBefore = Invoke-VM {
    $drvBefore = (Invoke-Native { & "$bin\strata.exe" driver status --json }) | ConvertFrom-Json
    if (-not $drvBefore.driver.available) { throw "strata_drv unavailable before upgrade" }
    $drvBefore.driver.boot_id
}
# In an interactive desktop session, start `"C:\Program Files\Strata\strata-ui.exe" --tray` before running the upgrade below.
$bootIdAfter = Invoke-VM {
    $p = Start-Process msiexec.exe -ArgumentList '/i','C:\StrataMsi\MesaStrata-0.1.1-x64.msi','/qn','/l*v','C:\Windows\Temp\strata-m6-upgrade.log' -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Live MSI upgrade failed or requested reboot (exit=$($p.ExitCode))" }

    if ((Get-Service MesaStrata).Status -ne 'Running') { throw "MesaStrata did not restart after live upgrade" }
    if (Get-Process strata-ui -ErrorAction SilentlyContinue) { throw "Old strata-ui.exe was not closed during upgrade" }
    if (-not (Test-Path 'C:\ProgramData\Strata\config.json')) { throw "ProgramData config.json lost during upgrade" }

    $drvAfter = (Invoke-Native { & "$bin\strata.exe" driver status --json }) | ConvertFrom-Json
    if (-not ($drvAfter.volumes | Where-Object { $_.source -eq 'data' -and $_.state -eq 'tracking' })) { throw "data volume not tracking after live upgrade" }
    Set-Content D:\m6-post-upgrade.txt "cbt-still-alive"
    $b2 = Invoke-Native { & "$bin\strata.exe" backup data }; Write-Host $b2
    if ($b2 -notmatch 'mode=cbt') { throw "Expected mode=cbt after live userspace upgrade: $b2" }
    $drvAfter.driver.boot_id
}
if ($bootIdAfter -ne $bootIdBefore) { throw "BootId changed across userspace-only upgrade ($bootIdBefore -> $bootIdAfter)" }

# B4. Interactive desktop UI checks:
# Part B4a — Sign in to the VM console as a standard non-admin user:
# - Run `"C:\Program Files\Strata\strata-ui.exe" --open` -> verify zero UAC prompt and live dashboard over `\\.\pipe\strata-svc-status`.
# - Verify non-admin `CreateNamedPipeW(L"\\\\.\\pipe\\strata-svc-status", ...)` fails with ERROR_ACCESS_DENIED and an idle pipe connection drops after 2s.
# - Probe the bound loopback port from PowerShell (`$port = (Get-NetTCPConnection -OwningProcess @(Get-Process strata-ui)[0].Id -State Listen).LocalPort`):
#     1) `curl.exe -s -o NUL -w "%{http_code}" -H "Host: evil.example:$port" "http://127.0.0.1:$port/"` -> expect 403.
#     2) `curl.exe -s -o NUL -w "%{http_code}" "http://127.0.0.1:$port/api/state"` -> expect 401.
#     3) `curl.exe -s -o NUL -w "%{http_code}" -X POST -H "Origin: http://evil.example" "http://127.0.0.1:$port/api/backup"` -> expect 401
#        (unauthenticated; `/auth?token=...` returns `303 Location: /s/<path_scope>/` with cookie `strata_session_<port>; Path=/s/<path_scope>/`,
#        and post-`/auth` `X-Strata-Csrf` / `Origin` / `Sec-Fetch-Site` `403` probes target `/s/<path_scope>/api/backup`, whereas bare `/api/backup`
#        returns `404` when authenticated — also verified in `strata-ui` automated tests).
# - Click "Open Admin Mode" and approve Over-The-Shoulder (OTS) UAC with a separate Administrator account -> verify the elevated `strata-ui.exe` shows a modal error dialog and exits immediately non-zero with zero resident elevated `strata-ui.exe` process, tray icon, or loopback listener (and elevated `strata-ui.exe --tray` under OTS UAC exits immediately non-zero without a dialog, tray icon, or listener).
# Part B4b — Sign in to the VM console as a split-token Administrator (medium-integrity interactive session):
# - With medium-integrity `strata-ui.exe` tray/dashboard running, click "Open Admin Mode" / "Back Up Now", approve UAC, verify the Admin Mode browser opens at Medium integrity via `explorer.exe` parent-process de-elevation, confirm the medium-integrity tray/dashboard stays responsive alongside Admin Mode without clobbering, and verify live `progress` phases + completed backup over `\\.\pipe\strata-svc`.
# - In Admin Mode with the backup server blackholed/unreachable, open Snapshots and confirm `GET /api/snapshots` bounds the wait to ~30s (terminating `--net-child` via Job Object and freeing the admin pipe slot) without starving `/api/state` (and rapid toggles abort prior fetches while concurrent queries beyond 2 return `503`).
# Part B4c — Sign in as non-split Administrator (`RID 500` with `FilterAdministratorToken=0`, or `EnableLUA=0`):
# - Verify `HKLM\...\Run\MesaStrataTray` (`strata-ui.exe --tray`) succeeds against High-IL `explorer.exe` even when `GetShellWindow()` appears a few seconds after logon (15s retry), while invoking `strata-ui.exe --open` before `explorer.exe` exists fails closed immediately.
# Part B4d — Idle status-pipe polling without waking sleeping sibling HDDs:
# - With `strata-ui.exe --tray` / dashboard open and a configured secondary HDD source spun down, verify `\\.\pipe\strata-svc-status` responses stay fresh via `DriverTopologyCache` / `DriverStatusCache` within the 2s deadline without waking the sleeping sibling HDD (including during a backup of a different source).

# B5. Recovery export (plus Ctrl-C/tray-exit/orphan export-tmp cleanup), strict 2-phase driver uninstall, and clean userspace MSI uninstall:
Invoke-VM {
    try {
        $ErrorActionPreference = "Continue"
        & "$bin\strata.exe" export-recovery --to C:\ProgramData\Strata\out 2>$null
        if ($LASTEXITCODE -eq 0) { throw "export-recovery into ProgramData\Strata unexpectedly succeeded" }
    } finally {
        $ErrorActionPreference = "Stop"
    }
    Invoke-Native { & "$bin\strata.exe" export-recovery --to E:\StrataRecovery } | Out-Host
    foreach ($f in @('E:\StrataRecovery\strata-restore.exe', 'E:\StrataRecovery\recovery.json')) {
        if (-not (Test-Path $f)) { throw "Missing exported recovery file: $f" }
    }
    if (Test-Path 'E:\StrataRecovery\client.key.dpapi') { throw "Secret DPAPI key leaked into recovery bundle" }
    # Also verify interactive Ctrl-C during `strata.exe export-recovery` and elevated tray `Exit` / MSI upgrade `WM_CLOSE` mid-export terminate `pnputil.exe` cleanly via Job Object / cancel and delete the `C:\ProgramData\Strata\export-tmp\export-<pid>-*` staging dir, and that a dead-PID orphan dir in `export-tmp` is swept on `Restart-Service MesaStrata` or the next `export-recovery`.

    # Phase 1 strips strata_drv from UpperFilters, disables boot-start loading, and refuses pre-reboot service deletion:
    Invoke-Native { powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$bin\scripts\Uninstall-StrataDriver.ps1" } -OkCodes @(3010) | Out-Host
    if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\strata_drv').Start -ne 4) { throw "strata_drv was not set to SERVICE_DISABLED (4) in Phase 1" }
    Invoke-Native { sc.exe query strata_drv } -OkCodes @(0) | Out-Null
    Invoke-Native { powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$bin\scripts\Uninstall-StrataDriver.ps1" -Finalize } -OkCodes @(1) | Out-Host
}
Restart-StrataVM
Invoke-VM {
    # Phase 2 post-reboot finalization deletes service and driver store package(s):
    Invoke-Native { powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$bin\scripts\Uninstall-StrataDriver.ps1" -Finalize } -OkCodes @(0) | Out-Host
    Invoke-Native { sc.exe query strata_drv } -OkCodes @(1060) | Out-Null
    $enum = Invoke-Native { pnputil.exe /enum-drivers }
    if ($enum -imatch '(?m)^\s*[^:]+:\s*(?:.+[\\/])?strata_drv\.inf\s*$') { throw "strata_drv.inf remained in driver store after -Finalize" }

    # Userspace MSI uninstall while strata-ui.exe --tray is running (launch `"C:\Program Files\Strata\strata-ui.exe" --tray` in the interactive desktop session first):
    # util:CloseApplication must close strata-ui.exe before RemoveFiles so msiexec /x exits 0 (not 3010) while removing binaries/scripts/service/Run/EventLog/PATH/shortcut and preserving ProgramData, volsnap, and strata_drv state:
    $volClass = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{71A27CDD-812A-11D0-BEC7-08002BE2092F}'
    $filtersBeforeUninstall = @((Get-ItemProperty $volClass).UpperFilters)
    $p = Start-Process msiexec.exe -ArgumentList '/x','C:\StrataMsi\MesaStrata-0.1.1-x64.msi','/qn','/l*v','C:\Windows\Temp\strata-m6-uninstall.log' -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "MSI uninstall failed or requested reboot (exit=$($p.ExitCode))" }
    if (Get-Process strata-ui -ErrorAction SilentlyContinue) { throw "strata-ui.exe was not closed during MSI uninstall" }
    if (Test-Path 'C:\Program Files\Strata\strata-ui.exe') { throw "strata-ui.exe remained after uninstall" }
    if (Test-Path 'C:\Program Files\Strata\strata-svc.exe') { throw "strata-svc.exe remained after uninstall" }
    if (Test-Path 'C:\Program Files\Strata\scripts\StrataDriverCommon.ps1') { throw "StrataDriverCommon.ps1 remained after uninstall" }
    if (Get-Service MesaStrata -ErrorAction SilentlyContinue) { throw "MesaStrata service remained after uninstall" }
    if (Test-Path "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\MesaStrata\MesaStrata.lnk") { throw "Start Menu shortcut remained after uninstall" }
    $runProps = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue
    if ($runProps -and ($null -ne $runProps.PSObject.Properties['MesaStrataTray'])) { throw "MesaStrataTray Run entry remained after uninstall" }
    if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\MesaStrata') { throw "EventLog Application\MesaStrata key remained after uninstall" }
    $machinePathAfter = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    if ($machinePathAfter -like '*C:\Program Files\Strata*') { throw "Machine PATH still contains C:\Program Files\Strata after uninstall" }
    if (-not (Test-Path 'C:\ProgramData\Strata\config.json')) { throw "MSI uninstall deleted C:\ProgramData\Strata" }
    $filtersAfterUninstall = @((Get-ItemProperty $volClass).UpperFilters)
    if ($filtersAfterUninstall -notcontains 'volsnap') { throw "volsnap missing from Volume UpperFilters after uninstall" }
    if (($filtersAfterUninstall -join ',') -ne ($filtersBeforeUninstall -join ',')) { throw "MSI uninstall unexpectedly mutated Volume UpperFilters" }
    Invoke-Native { sc.exe query strata_drv } -OkCodes @(1060) | Out-Null
}
# Restore-VMSnapshot -VMName $VM -Name "pre-strata-m6" -Confirm:$false
```

Expected: `Build-WindowsRelease.ps1` builds all four static-CRT binaries and emits clean `0.1.0` and `0.1.1` MSIs via `dotnet build MesaStrata.wixproj` with all `dumpbin /imports` assertions passing (zero dynamic CRT imports across all four binaries); fresh silent install exits `0` on a clean VM without VC++ Redistributable with Standby `MesaStrata` (failing loudly if `config.json`/`client.key.dpapi` are corrupt), Event Log, Machine `PATH`, `S-1-15-2-1` RX, `scripts\StrataDriverCommon.ps1`, Start Menu shortcut, `MesaStrataTray`, and zero driver/filter modifications; `strata init` reloads Standby automatically; live upgrade over active `strata_drv` + running `strata-ui.exe` exits `0` (zero reboot), closes/replaces `strata-ui.exe` (`WM_CLOSE`/`WM_ENDSESSION` same-session or deferred `TerminateProcess="0"` in Session 0), preserves `BootId` and `C:\ProgramData\Strata`, and keeps next backup in `mode=cbt`; `\\.\pipe\strata-svc-status` enforces read-only RPCs, denies non-admin `CreateNamedPipeW` (`0x0004` omitted), drops idle clients at 2s, and answers idle `strata-ui` polls within 2s via `DriverTopologyCache`/`DriverStatusCache` without waking sleeping sibling HDDs; unprivileged `strata-ui.exe` serves live read-only status with zero UAC prompt, rejects forged `Host` (`403`) and unauthenticated API calls (`401`), runs concurrently alongside elevated Admin Mode without clobbering, surfaces live `progress` phases, bounds `GET /api/snapshots` waits (~30s, terminating `--net-child` via Job Object) without starving `/api/state`, and on non-split Administrator (`RID 500` / `EnableLUA=0`) starts `--tray` cleanly against High-IL `explorer.exe` with 15s `GetShellWindow()` retry while failing closed immediately on `--open`; `strata export-recovery` rejects `ProgramData\Strata`, writes non-secret WinRE media, and cancels/terminates `pnputil.exe` cleanly via Job Object / cancel on Ctrl-C, elevated tray `Exit`, or MSI upgrade `WM_CLOSE`; 2-phase `Uninstall-StrataDriver.ps1` disables boot-start loading after stripping `UpperFilters` and enforces reboot before service/package deletion; and `msiexec /x ... /qn` while `strata-ui.exe --tray` is running closes `strata-ui.exe` before `RemoveFiles` and exits `0` (not `3010`), cleanly removing userspace, scripts, Start Menu shortcut, `MesaStrataTray`, Event Log source, and Machine `PATH` while preserving `C:\ProgramData\Strata`, `volsnap`, and `strata_drv` state.

Latest result: not run yet.

## Milestone 7 Pillar 3 — Read-Only VHDX File-Level Browsing (Hyper-V Gen 2)

Verifies Windows native read-only MS-VHDX v1.0 attachment (`virtdisk.dll` / `vhdmp.sys`), synthetic GPT volume wrapping, whole-disk and `--partition` browsing, `--mount-dir` binding, `--delta` incremental VHDX refresh, read-only enforcement, and handle-scoped auto-detach on a Windows 11 Enterprise Hyper-V Gen 2 VM (cannot run in the Linux dev sandbox because `vhdmp.sys`, `virtdisk.dll`, and Win32 `SetVolumeMountPointW` are Windows-only):

1. **Import hygiene:** `dumpbin /imports` (enforced by `Build-WindowsRelease.ps1`) confirms all four release binaries carry zero dynamic CRT (`vcruntime*`/`ucrtbase*`/`api-ms-win-crt-*`) imports, `strata-svc.exe` and `strata-cli.exe` carry zero `user32.dll`, `gdi32.dll`, or `shell32.dll` imports, and `strata-restore.exe` carries zero `virtdisk.dll` (or other forbidden WinRE) imports.
2. **Offline export (`--no-mount`) & Hyper-V/Windows compatibility:** `strata.exe browse data --out C:\Temp\data.vhdx --no-mount --verify` (and `--restore-token`, plus `--sector-size 4096` for 4Kn standalone volumes) emits a valid dynamic MS-VHDX v1.0 image. On a Windows host with the `Hyper-V-PowerShell` feature enabled, `Test-VHD` / `Get-VHD` accept it as `Dynamic` (`BlockSize = 2 MiB`, container-sparse on disk) and `Mount-VHD -ReadOnly` mounts cleanly without colliding with the live `D:\` disk GUID; inside a guest VM without `Hyper-V-PowerShell`, inbox `Mount-DiskImage -ImagePath C:\Temp\data.vhdx -Access ReadOnly` / `Dismount-DiskImage` verifies native Windows VHDX attachment.
3. **Interactive read-only mount, `--mount-dir`, `--delta`, and auto-detach:**
   - `strata.exe browse data --out C:\Temp\data.vhdx --mount-dir C:\Temp\mnt` (using admin-only NTFS/ReFS directories with admin-owned ancestors and no untrusted write DACL; also verifying non-empty dir, leaf `mklink /J` junction/reparse point, untrusted standard-user-owned intermediate junction `mklink /J C:\Users\<stduser>\mnt-parent C:\Temp` -> `--mount-dir C:\Users\<stduser>\mnt-parent\mnt`, admin-owned intermediate directories inheriting `Authenticated Users:(M)` under `C:\` or `D:\` rejected by `WIN_DACL_UNTRUSTED_DIR_MUTATE_MASK` while permitting stock `C:\`, `C:\ProgramData`, `C:\Windows`, and secondary NTFS volume root `D:\` under `WIN_DACL_UNTRUSTED_ROOT_MUTATE_MASK`, user-profile / Medium-IL-writable NTFS dirs such as `%USERPROFILE%\...` even for the elevated admin's own user SID, admin-only NTFS dirs retaining an untrusted inherit-only write ACE such as `Authenticated Users:(OI)(CI)(IO)(M)` while permitting stock `CREATOR OWNER:(OI)(CI)(IO)(GA)`, and FAT32/exFAT `--out` mount targets are rejected before download, while `--no-mount --out` still supports user-profile and FAT32/exFAT paths) pins both the VHDX parent directory and the mount parent directory via strict-admin ancestor verification (`VerifiedDir`, non-`FILE_SHARE_DELETE`, every ancestor from the volume root verified on a persistent-ACL volume as `LocalSystem`/`Administrators`/`TrustedInstaller` without untrusted mutation ACEs, and retaining cross-volume mounted-folder prefix pins across `OpenVirtualDisk`, `SetVolumeMountPointW`, and `DeleteVolumeMountPointW`), holds the VHDX leaf open (`FILE_READ_DATA`, `FILE_SHARE_READ` only) across `OpenVirtualDisk` + `AttachVirtualDisk`, enforces persistent NTFS/ReFS ACLs + strict admin owner (`LocalSystem`/`Administrators`, plus `TrustedInstaller` on parent dirs only) + admin-only write DACL (including `INHERIT_ONLY_ACE` entries; rejecting `TokenUser`/non-admin write ACEs) on both parent and leaf for `--out` and `--mount-dir`, binds the read-only volume at the canonical DOS path `C:\Temp\mnt`, serves readable backup files with exact SHA-256 hashes, rejects writes (`ERROR_WRITE_PROTECT`), and on Enter, Ctrl+C, or console-window close (`CTRL_CLOSE_EVENT`) re-verifies persistent ACLs, strict admin parent/leaf ownership, admin-only write DACL, canonical DOS path containment, and that the pinned leaf's `IO_REPARSE_TAG_MOUNT_POINT` target still matches the bound volume GUID before calling `DeleteVolumeMountPointW` + `DetachVirtualDisk` (refusing `DeleteVolumeMountPointW` if the mount point was removed or replaced with an unrelated target).
   - Omitting `--out` (`strata.exe browse data`) stages temporary VHDX files as `strata-browse-tmp-<pid>-*.vhdx` (or `strata-browse-keep-<pid>-*.vhdx` when `--keep` is passed) inside admin-only `%ProgramData%\Strata\browse-tmp` (`PROTECTED_DIR_SDDL`, never user-writable `%TEMP%`) and deletes temporary VHDX files handle-relative via `delete_regular_file_in_dir` after detach (or on pre-attach failure/cancel).
   - Mutating `D:\`, backing up gen 2, and re-running `strata.exe browse data latest --out C:\Temp\data.vhdx --delta --verify --mount-dir C:\Temp\mnt` refreshes only changed blocks and exposes the updated files.
   - `strata.exe browse sys latest` (including `--mount-dir`, verifying volume polling waits for NTFS OS partition rather than mounting ESP/WinRE) and `strata.exe browse sys latest --partition p3_os` attach whole-disk and single-partition VHDX images with fresh GUIDs (leaving live `C:` untouched).
   - Terminating `strata.exe browse data` unexpectedly (without `--keep`) verifies `vhdmp.sys` automatically detaches the virtual disk (no `ATTACH_VIRTUAL_DISK_FLAG_PERMANENT_LIFETIME`), and that the leftover dead-PID `strata-browse-tmp-<pid>-*.vhdx` orphan is swept on next `MesaStrata` startup or next auto-temp `strata browse` without deleting active/attached VHDXs or `strata-browse-keep-*` outputs.

```powershell
# On Windows 11 Gen 2 VM (assumes configured 'data' volume source and 'sys' disk source):
$ErrorActionPreference = "Stop"
$bin = "C:\Program Files\Strata"
function Invoke-Native([scriptblock]$Cmd, [int[]]$OkCodes = @(0), [switch]$ExpectFail) {
    try { $ErrorActionPreference = "Continue"; $global:LASTEXITCODE = 0; $out = & $Cmd }
    finally { $ErrorActionPreference = "Stop" }
    if ($ExpectFail) { if ($LASTEXITCODE -eq 0) { throw "Command unexpectedly succeeded: $Cmd`n$out" } }
    elseif ($OkCodes -notcontains $LASTEXITCODE) { throw "Command failed ($LASTEXITCODE): $Cmd`n$out" }
    ($out | Out-String)
}
# Ensure C:\Temp (and C:\Temp\mnt) has strict admin-only persistent NTFS ACLs for mounting:
New-Item -ItemType Directory -Force C:\Temp\mnt | Out-Null
Invoke-Native { icacls C:\Temp /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' } | Out-Null

# 1. Offline VHDX export + native Windows VHDX attach check:
#    (Get-VHD / Test-VHD require the Hyper-V-PowerShell feature on the host; inside a guest VM
#     without Hyper-V tools, inbox Mount-DiskImage -Access ReadOnly exercises vhdmp.sys directly.)
Invoke-Native { & "$bin\strata.exe" browse data --out C:\Temp\data.vhdx --no-mount --verify } | Out-Host
if (Get-Command Get-VHD -ErrorAction SilentlyContinue) {
    Get-VHD C:\Temp\data.vhdx | Select-Object VhdFormat, VhdType, BlockSize, Size, FileSize
    if (-not (Test-VHD C:\Temp\data.vhdx)) { throw "Test-VHD failed on data.vhdx" }
} else {
    Mount-DiskImage -ImagePath C:\Temp\data.vhdx -Access ReadOnly | Out-Null
    try { Get-DiskImage -ImagePath C:\Temp\data.vhdx | Get-Disk | Get-Partition | Get-Volume }
    finally { Dismount-DiskImage -ImagePath C:\Temp\data.vhdx }
}

# 2. Negative --mount-dir and --out guards (non-empty dir, leaf junction, untrusted user-owned intermediate junction,
#    user-profile / Medium-IL-writable NTFS dir, and FAT32/exFAT mount target must fail fast; --no-mount --out still succeeds):
Set-Content C:\Temp\mnt\block.txt "x"
Invoke-Native -ExpectFail { & "$bin\strata.exe" browse data --out C:\Temp\data.vhdx --mount-dir C:\Temp\mnt 2>$null } | Out-Null
Remove-Item C:\Temp\mnt\block.txt -Force
Invoke-Native { cmd /c mklink /J C:\Temp\mnt-junc C:\Temp\mnt } | Out-Null
try {
    Invoke-Native -ExpectFail { & "$bin\strata.exe" browse data --out C:\Temp\data.vhdx --mount-dir C:\Temp\mnt-junc 2>$null } | Out-Null
} finally {
    Invoke-Native { cmd /c rmdir C:\Temp\mnt-junc } | Out-Null
}
# As a standard non-admin user, create `cmd /c mklink /J C:\Users\<stduser>\mnt-parent C:\Temp` and verify
# `& "$bin\strata.exe" browse data --out C:\Temp\data.vhdx --mount-dir C:\Users\<stduser>\mnt-parent\mnt` fails.

# 3. Interactive read-only mount at --mount-dir (or auto drive letter), write-protect check, and clean detach:
# In terminal 1:  & "$bin\strata.exe" browse data --out C:\Temp\data.vhdx --mount-dir C:\Temp\mnt
# In terminal 2:  Get-ChildItem C:\Temp\mnt; $roOk = $false; try { Set-Content C:\Temp\mnt\ro.txt "fail" -EA Stop } catch { $roOk = $true }; if (-not $roOk) { throw "RO failed" }
# Press Enter (or Ctrl+C / close console) in terminal 1 -> confirm C:\Temp\mnt is empty/unbound and Get-Disk shows VHDX detached.

# 4. Incremental --delta refresh + whole-disk / --partition browse:
Invoke-Native { & "$bin\strata.exe" browse data latest --out C:\Temp\data.vhdx --delta --verify --no-mount } | Out-Host
Invoke-Native { & "$bin\strata.exe" browse sys latest --out C:\Temp\sys.vhdx --no-mount --verify } | Out-Host
Invoke-Native { & "$bin\strata.exe" browse sys latest --partition p3_os --out C:\Temp\p3.vhdx --no-mount --verify } | Out-Host
if (Get-Command Get-VHD -ErrorAction SilentlyContinue) {
    Get-VHD C:\Temp\sys.vhdx, C:\Temp\p3.vhdx | Select-Object Path, VhdFormat, VhdType, Size, FileSize
}
```

Expected: zero forbidden DLL imports (`strata-restore.exe` has zero `virtdisk.dll`); `Get-VHD` reports `VHDX` / `Dynamic` / `2097152` block size (or `Mount-DiskImage -Access ReadOnly` attaches cleanly in a guest VM); mounting enforces strict admin-only persistent NTFS/ReFS custody (admin-owned immutable ancestors from volume root verified against `WIN_DACL_UNTRUSTED_DIR_MUTATE_MASK` / `WIN_DACL_UNTRUSTED_ROOT_MUTATE_MASK`, strict admin owner, and admin-only write DACL) on `--mount-dir` and `--out` (failing fast before download on admin-owned directories inheriting `Authenticated Users:(M)`, user-profile / Medium-IL-writable dirs, or FAT32/exFAT while `--no-mount --out` still supports them), rejects non-empty directories, leaf `mklink /J` junctions, and untrusted user-owned intermediate junctions, pins both `--out` and `--mount-dir` parent directories and any cross-volume mounted-folder prefixes across `OpenVirtualDisk`, `SetVolumeMountPointW`, and `DeleteVolumeMountPointW`, mounts the OS/data NTFS volume read-only (refusing writes), re-verifies ACLs/ownership/DACL, canonical DOS path, and the bound volume GUID reparse target before `DeleteVolumeMountPointW`, and unbinds + detaches cleanly on Enter, Ctrl+C, console close, or abrupt process termination; `--delta` refreshes only modified blocks; and live host disks/volumes remain untouched.

Latest result: not run yet.

## Milestone 7 Pillar 2 — Windows File Sources (`FSCTL_GET_RETRIEVAL_POINTERS` + CBT) & `VolumeCbtHub` Multiplexing (Hyper-V Gen 2)

Verifies Windows File sources backed by `FSCTL_GET_RETRIEVAL_POINTERS` + `FSCTL_QUERY_FILE_REGIONS` + persisted `<state_dir>\extents-<source>.bin` diff intersected with `strata-drv` CBT and userspace per-volume `VolumeCbtHub` sharing on a Windows 11 Enterprise Hyper-V Gen 2 VM (cannot run in the Linux dev sandbox because Win32 `GetFinalPathNameByHandleW`, `FSCTL_GET_RETRIEVAL_POINTERS`, `FSCTL_QUERY_FILE_REGIONS`, NTFS/ReFS sparse/compressed/MFT-resident/block-cloning/VDL attributes, VSS shadow copies, and `strata_drv.sys` are Windows-only):

1. **Admission refusals, untrusted reparse-point rejection & canonical mount-point/junction dedup:**
   - Reject UNC paths (`\\server\share\a.vhdx`), Win32 device paths (`\\.\PhysicalDrive0`, `\\?\Pipe\...`), Alternate Data Streams (`D:\VMs\dev.img:ads`), WOF/Cloud/reparse-point files, directories (`D:\VMs`), EFS-encrypted files (`cipher /e`), `--exclude` on `--file`, and files hosted on refused volumes (BitLocker / removable USB/SD / TCG Opal).
   - Mount `D:\` at a hardened admin-only NTFS directory mount point `C:\MntD` (or create a hardened admin-only junction `C:\LinkVMs -> D:\VMs` after verifying an un-hardened junction inheriting `Authenticated Users:(M)` from `C:\` is rejected): verify `strata add vm1 --file C:\MntD\vm.vhdx --interval 15m` resolves the true hosting volume `D:\` (inheriting `D:\`'s refusal checks and CBT tracking), and `strata add vm1dup --file D:\vm.vhdx --interval 15m` is rejected as a duplicate while co-locating `data` (`--volume D:\`) and `vm1` (`--file D:\vm.vhdx`) succeeds.
   - Replace a parent directory with an unprivileged-user-owned NTFS junction (`mklink /J D:\Users\<stduser>\junc C:\Windows\System32\config`, owned by a standard user) or an admin-owned junction retaining untrusted write/delete ACEs (such as inherited `Authenticated Users:(M)` on `C:\LinkVMs`), and replace/point a leaf file via symlink (`mklink D:\VMs\sym.img D:\VMs\dev.img`): verify `strata add`, `strata backup` (including handle-relative `NtCreateFile` non-`FILE_SHARE_DELETE` pinning and `open_non_reparse_file_under_root` blocking intermediate shadow-volume junctions before `STATUS_REPARSE`), `strata status` / `strata driver status` (reports `resolve-error`), `strata restore --replace --yes`, `strata browse --out`, and `strata-restore disk --target <file>` all reject untrusted parent junctions and leaf file symlinks without following or truncating the target, while a hardened admin-only NTFS volume mount point (`C:\MntD`) / junction (`C:\LinkVMs`) continues to resolve, back up, and restore cleanly.
2. **Co-located Volume + File alternating CBT backups (`VolumeCbtHub`):**
   - Run baseline `mode=resync` on both `data` (`--volume D:\`) and `vm1` (`--file D:\vm.vhdx`), confirm `strata driver status` shows both sources in `tracking` state on the same NT volume device and `<state_dir>\extents-vm1.bin` is written.
   - Alternate writes + backups (`mutate D:\other.bin` -> `backup data` -> `mutate D:\vm.vhdx` -> `backup vm1` -> `mutate both` -> `backup data` -> `backup vm1`): verify EVERY subsequent backup of both sources completes in `mode=cbt` with zero ping-pong resyncs and exact restored SHA-256 hashes (including writes that occurred before the sibling's backup).
3. **Moved-run dedup, ReFS block cloning, `ValidDataLength < FileSize`, sparse-hole discard & fail-closed fallbacks:**
   - Defrag / move `D:\vm.vhdx` extents (`defrag D: /D`) without altering content: verify next `strata backup vm1` runs in `mode=cbt` with `blocks_sent=0`.
   - On ReFS (block cloning via `FSCTL_DUPLICATE_EXTENTS_TO_FILE` pointing at clean clusters) and NTFS/ReFS truncate + re-extend (`ValidDataLength < FileSize` via `FSCTL_QUERY_FILE_REGIONS`): verify persisted `extents-<source>.bin` diff + VDL clamping catch every logical change and zero-beyond-VDL block in `mode=cbt` with exact restored SHA-256 (and deleting `extents-<source>.bin` fails closed to `mode=resync`).
   - Enable sparse (`fsutil sparse setflag D:\vm.vhdx`) and punch a 256 KiB hole (`fsutil sparse setrange D:\vm.vhdx 65536 262144`): verify next `strata backup vm1` runs in `mode=cbt` with `blocks_discarded=4` and `blocks_sent=0`.
   - Test fail-closed `mode=resync` fallbacks: (a) NTFS-compressed file (`compact /c`), (b) MFT-resident tiny file (`< 512` bytes), and (c) atomic file replacement (`Move-Item -Force tmp.vhdx D:\vm.vhdx` changing `FileIdentity` file index); verify every case succeeds in `mode=resync` with exact restored bytes and then resumes `mode=cbt` (for non-compressed/non-resident files).
4. **File restore (`--yes`, beside-original, `--replace`, `\\?\` paths, sparse preservation):**
   - Restore beside the original (`strata restore vm1 latest --to D:\vm-restored.vhdx --verify`, also verifying `\\?\D:\vm-restored2.vhdx` / `\\?\Volume{uuid}\...` file paths) WITHOUT `--yes`: succeeds, preserves sparse holes (`fsutil file queryallocatedranges D:\vm-restored.vhdx`), and matches SHA-256.
   - Restore over an existing file WITHOUT `--yes` (`strata restore vm1 latest --to D:\vm-restored.vhdx`): rejected; succeeds with `--yes`.
   - Restore in place with rebase omitting `--to` (`strata restore vm1 <gen1-snap> --replace --yes`): defaults to configured `D:\vm.vhdx`, restores gen 1 bytes, and rebases server history cleanly.

```powershell
# On Windows 11 Gen 2 VM with strata_drv tracking D:\ and configured volume source 'data' (D:\):
$ErrorActionPreference = "Stop"
$bin = "C:\Program Files\Strata"
function Invoke-Native([scriptblock]$Cmd, [int[]]$OkCodes = @(0), [switch]$ExpectFail) {
    try { $ErrorActionPreference = "Continue"; $global:LASTEXITCODE = 0; $out = & $Cmd }
    finally { $ErrorActionPreference = "Stop" }
    if ($ExpectFail) { if ($LASTEXITCODE -eq 0) { throw "Command unexpectedly succeeded: $Cmd`n$out" } }
    elseif ($OkCodes -notcontains $LASTEXITCODE) { throw "Command failed ($LASTEXITCODE): $Cmd`n$out" }
    ($out | Out-String)
}
New-Item -ItemType Directory -Force D:\VMs | Out-Null

function Fill-Bytes([byte[]]$Buf, [byte]$Val) {
    $Buf[0] = $Val
    for ($k = 1; $k -lt $Buf.Length; $k *= 2) {
        [Buffer]::BlockCopy($Buf, 0, $Buf, $k, [Math]::Min($k, $Buf.Length - $k))
    }
}

# Create a 4 MiB sparse test file with non-zero pattern + sparse hole:
Invoke-Native { fsutil file createnew D:\VMs\dev.img 4194304 } | Out-Null
Invoke-Native { fsutil sparse setflag D:\VMs\dev.img } | Out-Null
$fs = [IO.File]::OpenWrite('D:\VMs\dev.img')
$buf = New-Object byte[] 65536
for ($i = 0; $i -lt 16; $i++) { Fill-Bytes $buf ([byte](0x20 + $i)); $fs.Position = $i * 65536; $fs.Write($buf, 0, $buf.Length) }
$fs.Dispose()
Invoke-Native { fsutil sparse setrange D:\VMs\dev.img 131072 131072 } | Out-Null

# 1. Admission checks, untrusted reparse rejection, admin junction support & co-location with Volume source 'data':
Invoke-Native -ExpectFail { & "$bin\strata.exe" add bad1 --file \\server\share\x.img --interval 15m 2>$null } | Out-Null
Invoke-Native -ExpectFail { & "$bin\strata.exe" add bad2 --file D:\VMs --interval 15m 2>$null } | Out-Null
Invoke-Native -ExpectFail { & "$bin\strata.exe" add bad3 --file D:\VMs\dev.img --exclude '*.tmp' --interval 15m 2>$null } | Out-Null
Invoke-Native -ExpectFail { & "$bin\strata.exe" add bad4 --file D:\VMs\dev.img:ads --interval 15m 2>$null } | Out-Null
Invoke-Native { cmd /c mklink D:\VMs\sym.img D:\VMs\dev.img } | Out-Null
Invoke-Native { cmd /c mklink /J D:\VMs\unpriv-junc C:\Windows\System32\config } | Out-Null
Invoke-Native { icacls D:\VMs\unpriv-junc /setowner Users /L } | Out-Null
Invoke-Native { cmd /c mklink /J C:\LinkVMs D:\VMs } | Out-Null
try {
    Invoke-Native -ExpectFail { & "$bin\strata.exe" add badsym --file D:\VMs\sym.img --interval 15m 2>$null } | Out-Null
    Invoke-Native -ExpectFail { & "$bin\strata.exe" add badjunc --file D:\VMs\unpriv-junc\SYSTEM --interval 15m 2>$null } | Out-Null
    # Un-hardened C:\LinkVMs inherits Authenticated Users:(M) from C:\ and must be rejected until hardened:
    Invoke-Native -ExpectFail { & "$bin\strata.exe" add badlink --file C:\LinkVMs\dev.img --interval 15m 2>$null } | Out-Null
    Invoke-Native { icacls C:\LinkVMs /L /inheritance:r /grant:r 'SYSTEM:(F)' 'BUILTIN\Administrators:(F)' 'BUILTIN\Users:(RX)' } | Out-Null
    Invoke-Native { & "$bin\strata.exe" add vmfile --file C:\LinkVMs\dev.img --interval 15m } | Out-Host
    Invoke-Native -ExpectFail { & "$bin\strata.exe" add vmdup --file D:\VMs\dev.img --interval 15m 2>$null } | Out-Null
    Invoke-Native { & "$bin\strata.exe" driver status } | Out-Host   # Both 'data' and 'vmfile' show STATE=tracking on D:\
} finally {
    Remove-Item D:\VMs\sym.img -Force -ErrorAction SilentlyContinue
    Invoke-Native { cmd /c rmdir D:\VMs\unpriv-junc } -OkCodes @(0, 2) | Out-Null
    Invoke-Native { cmd /c rmdir C:\LinkVMs } -OkCodes @(0, 2) | Out-Null
}
Invoke-Native { & "$bin\strata.exe" remove vmfile } | Out-Null
Invoke-Native { & "$bin\strata.exe" add vmfile --file D:\VMs\dev.img --interval 15m } | Out-Host

# 2. Alternating Volume + File CBT backups (no ping-pong resyncs):
Invoke-Native { & "$bin\strata.exe" backup data } | Out-Host     # Baseline or CBT
Invoke-Native { & "$bin\strata.exe" backup vmfile } | Out-Host   # Gen 1: mode=resync
Set-Content D:\other.txt "vol-change-1"
$bVol = Invoke-Native { & "$bin\strata.exe" backup data }; if ($bVol -notmatch 'mode=cbt') { throw "Expected mode=cbt on data: $bVol" }
$fs = [IO.File]::OpenWrite('D:\VMs\dev.img'); Fill-Bytes $buf 0xAA; $fs.Position = 65536; $fs.Write($buf, 0, $buf.Length); $fs.Dispose()
$bFile = Invoke-Native { & "$bin\strata.exe" backup vmfile }; if ($bFile -notmatch 'mode=cbt') { throw "Expected mode=cbt on vmfile: $bFile" }

# 2b. Post-add symlink/unprivileged-junction swap rejected by backup, driver status & restore --replace without target mutation:
Move-Item D:\VMs\dev.img D:\VMs\dev.img.real
Invoke-Native { cmd /c mklink D:\VMs\dev.img D:\VMs\dev.img.real } | Out-Null
try {
    Invoke-Native -ExpectFail { & "$bin\strata.exe" backup vmfile 2>$null } | Out-Null
    $ds = Invoke-Native { & "$bin\strata.exe" driver status }; if ($ds -notmatch 'resolve-error') { throw "Expected resolve-error on symlink: $ds" }
    Invoke-Native -ExpectFail { & "$bin\strata.exe" restore vmfile latest --replace --yes 2>$null } | Out-Null
} finally {
    Remove-Item D:\VMs\dev.img -Force -ErrorAction SilentlyContinue
    Move-Item D:\VMs\dev.img.real D:\VMs\dev.img -Force
}

# 3. Sparse-hole punch (CBT discard) + atomic replace (fail-closed resync):
Invoke-Native { fsutil sparse setrange D:\VMs\dev.img 262144 131072 } | Out-Null
$bHole = Invoke-Native { & "$bin\strata.exe" backup vmfile }; Write-Host $bHole
if ($bHole -notmatch 'mode=cbt' -or $bHole -notmatch 'blocks_discarded=2') { throw "Expected CBT sparse discard: $bHole" }
Copy-Item D:\VMs\dev.img D:\VMs\dev.tmp; Move-Item -Force D:\VMs\dev.tmp D:\VMs\dev.img
$bRep = Invoke-Native { & "$bin\strata.exe" backup vmfile }; Write-Host $bRep
if ($bRep -notmatch 'mode=resync') { throw "Expected fail-closed resync after FileIdentity change: $bRep" }

# 4. File restore: beside original (no --yes), overwrite guard (--yes), sparse check, --replace omitting --to:
Invoke-Native { & "$bin\strata.exe" restore vmfile latest --to D:\VMs\restored.img --verify } | Out-Host
Invoke-Native { fsutil file queryallocatedranges D:\VMs\restored.img } | Out-Host
Invoke-Native -ExpectFail { & "$bin\strata.exe" restore vmfile latest --to D:\VMs\restored.img 2>$null } | Out-Null
Invoke-Native { & "$bin\strata.exe" restore vmfile latest --to D:\VMs\restored.img --yes --verify } | Out-Host
$snaps = Invoke-Native { & "$bin\strata.exe" snapshots vmfile }
# Invoke-Native { & "$bin\strata.exe" restore vmfile <gen1-snap> --replace --yes } | Out-Host
```

Expected: admission rejects UNC/device/ADS/reparse/directory/EFS/`--exclude`/duplicates across mount points while permitting Volume + File co-location and hardened admin-only NTFS volume mount points / junctions (rejecting un-hardened junctions inheriting `Authenticated Users:(M)`); unprivileged-user-owned or untrusted-writable intermediate NTFS junctions and leaf file symlinks are rejected across `strata add`, `backup`, `status` / `driver status`, and `restore --replace --yes` without following or truncating targets; alternating Volume and File backups stay in `mode=cbt` with zero ping-pong resyncs and zero missed dirty bits; moved runs deduplicate to `blocks_sent=0`, ReFS block clones and `ValidDataLength < FileSize` ranges reconcile cleanly via `extents-<source>.bin` diff + `FSCTL_QUERY_FILE_REGIONS`; newly punched sparse holes emit `Discard` in `mode=cbt`; compressed, MFT-resident, missing-extent-map, and atomically replaced files fail closed to `mode=resync`; and file restores preserve sparse ranges, accept `\\?\` file paths, allow beside-original without `--yes`, enforce `--yes` on overwrite, and default `--to` to the configured file path under `--replace`.

Latest result: not run yet.

## Milestone 7 Pillar 1 — Optional Model 1B `LastChanceShutdown` Raw 16–64 MiB GPT Partition CBT Persistence (Hyper-V Gen 2)

Verifies optional cross-reboot Model 1B CBT persistence via a dedicated raw 16–64 MiB GPT partition (`STRATA_CBT_STORE_TYPE_GUID = {9B7E52C4-3F8A-4D61-A82E-1C4F7B90E352}`) and `WdfDeviceLastChanceShutdown` on a Windows 11 Enterprise Hyper-V Gen 2 VM (cannot run in the Linux dev sandbox because KMDF `LastChanceShutdown`, `IoRegisterPlugPlayNotification`, raw kernel partition I/O, Driver Verifier, and real cold reboot / hard power-off transitions require Windows kernel hardware/VM execution):

1. **WDK static analysis, Driver Verifier & `kdnet` gate (`LoadOrderGroup = Filter` + stack order):**
   - Build `drivers/strata-drv/strata_drv.vcxproj` (`Release|x64`) with WDK `/analyze` (`DriverRecommendedRules.ruleset`) and CodeQL (`microsoft/windows-drivers:windows-driver-suites/recommended.qls`; Static Driver Verifier was retired by Microsoft in WDK `10.0.26100` / VS 2022+ and superseded by `/analyze` + CodeQL): require zero errors/defects across `cbt_core.c`, `cbt_store.c`, `driver.c`, `volume.c`, `control.c`, and `store.c`, explicitly validating `StrataFlushRegistryKey` (`WdfRegistryWdmGetHandle` -> `ZwFlushKey`) at `PASSIVE_LEVEL`, `StrataStoreInvalidateForTeardown` / `StrataStoreInvalidateOrDeferIrp` (`PASSIVE_LEVEL` inline vs `> PASSIVE_LEVEL` deferred `WDFWORKITEM`), and `IoCopyCurrentIrpStackLocationToNext` + direct lower `IoCallDriver` on pended IRPs with zero C6031/C28193/C28121/IRQL/handle findings.
   - Enable WDF Verifier (`Wdf\VerifierOn = 1`, matching M4 B1) and Driver Verifier with standard + IRQL + pool + Code Integrity checks (`verifier /flags 0x020009BB /driver strata_drv.sys` — standard checks `0x000009BB` + Code Integrity `0x02000000`) and attach `kdnet` over Hyper-V Gen 2 VM debugging. Confirm `HKLM\SYSTEM\CurrentControlSet\Services\strata_drv\Group == "Filter"` (`LoadOrderGroup = Filter`), and run `!devstack <C: HarddiskVolumeX PDO>` in `kdnet` (locate via `!drvobj \Driver\strata_drv 2` or `!object \GLOBAL??\C:`) to confirm `strata_drv` remains strictly above `volsnap` on `C:` (PnP `Volume\UpperFilters` order unaffected) while registering `WdfDeviceLastChanceShutdown` after `WdfLoadGroup`/storage and before `Boot File System` (`ntfs.sys`) / `File System` (`refs`/`fastfat`/`exfat`) so LIFO `IoShutdownSystem(1)` runs filesystems before `StrataStoreHandleShutdown`. Confirm zero bugchecks (including zero `0x35` stack-location, `0xC9` I/O Manager, or `0x10D` WDF violations) across `ZwFlushKey` registry flushes (strictly `PASSIVE_LEVEL`), zero pageable-code/pool accesses, zero heap allocations, zero file I/O, and zero registry/flush calls during `StrataEvtControlShutdown` (`LastChanceShutdown`) and `StrataStoreInvalidatePostShutdown` / `StrataStoreInvalidateForTeardown`, and clean PnP target removal / driver unload.
2. **Create 32 MiB GPT partition & bind Model 1B store:**
   - Shrink or attach a fixed (non-removable) GPT disk and create a 32 MiB raw partition (no drive letter, unformatted) with GPT Type GUID `{9B7E52C4-3F8A-4D61-A82E-1C4F7B90E352}`.
   - Verify admission refusals first: binding a wrong Type GUID, a `< 16 MiB` or `> 64 MiB` partition, a removable USB/SD disk, a guest-attached `.vhdx` (`BusTypeFileBackedVirtual`), or a formatted NTFS partition fails loudly without modifying disk sectors.
   - Run `strata cbt-store bind --partition-guid <GUID>`, `strata cbt-store status --json`, `strata driver status --json`, and check `strata-ui` CBT Driver Health card: confirm `strata cbt-store status --json` reports `configured=true`, `bound=true`, `loadedOnBoot=false` (initial bind; re-binding a populated store clears any existing `VALID_SHUTDOWN` headers lower-`SlotSeq`-first with per-slot flush before writing `CONSUMED(0)`), `slotSeq=0`, `lastStatus="0x00000000 (STATUS_SUCCESS)"`, `strata driver status --json` reports `driver.model1b_configured=true`, `driver.model1b_bound=true`, `driver.model1b_loaded_on_boot=false`, `driver.model1b_slot_seq=0`, and `strata-drv` does NOT self-track the store partition.
3. **Clean cold reboot preserves `mode=cbt` on both `disk:system` (`C:`) and `D:\` (with restored `chkdsk /scan` & byte-exact SHA-256):**
   - Run baseline + incremental backups on BOTH `disk:system` (`C:`) and a GPT NTFS data volume (`D:\`) so `mode=cbt` is active on both volumes.
   - Write known pre-reboot marker files (`C:\Temp\pre-reboot.bin` and `D:\pre-reboot.bin`) and record their SHA-256 digests, then cleanly cold reboot (`Restart-Computer -Force`) — NOT Fast Startup/hibernation.
   - After reboot, check `strata cbt-store status --json`, `strata driver status --json`, plain text `strata driver status`, and `strata-ui` CBT Driver Health card: confirm `strata cbt-store status --json` reports `configured=true`, `bound=true`, `loadedOnBoot=true`, `slotSeq=1`, `persistedVolumes >= 2` (both `C:` and `D:`), zero post-shutdown invalidations (`loadedOnBoot=true` with `g_Store.ShutdownInvalidated == 0` on `kdnet` before power-off); `strata driver status --json` shows `driver.boot_id` changed, `driver.model1b_loaded_on_boot=true`, `driver.model1b_slot_seq=1`, `driver.model1b_persisted_volumes >= 2`, and both volumes at `volumes[*].state == "tracking"` with preserved `volumes[*].epoch_id`; plain text `strata driver status` shows `PERSISTED_BOOT` set and `RESYNC_REQUIRED` absent in the `FLAGS` column; and `schedule.json` (`cbt.continuityId` / `partitionCbt.<part>.continuityId`) / `kdnet` confirm both volumes preserved `ContinuityId`.
   - Write known post-reboot marker files (`C:\Temp\post-reboot.bin` and `D:\post-reboot.bin`) and record their SHA-256 digests, then run `strata backup data` and `strata backup sysdisk` (covering `C:`): verify BOTH complete in `mode=cbt` (zero post-reboot full resync!).
   - Restore the post-reboot `mode=cbt` backups for BOTH `C:` (materialize via `strata browse sysdisk latest --out C:\Temp\sysdisk-cbt.vhdx --no-mount --verify` or restore the `C:` volume backup to a spare target volume/VHDX) and `D:\` (restore to a spare target volume/VHDX), mount the restored volumes, run `chkdsk <TargetLetter>: /scan` on each asserting **0 errors**, and verify byte-exact SHA-256 on both pre-reboot and post-reboot marker files (`pre-reboot.bin` and `post-reboot.bin`) on both volumes. Also verify that renaming a previously excluded file out of `%TEMP%` / `exclude_globs` (or adding an unexcluded hardlink) across the clean reboot still recovers its live non-zero contents in `mode=cbt` via `exclusions.vol.data.bin` symmetric-difference diffing, and that tampering/deleting the sidecar forces `mode=resync`.
4. **Negative check — late write after `VALID_SHUTDOWN` commit fails closed synchronously to `CONSUMED` -> `mode=resync`:**
   - With `mode=cbt` active on `C:` / `D:\` and `kdnet` attached under Driver Verifier (`0x020009BB`), trigger a clean reboot (`Restart-Computer -Force`) and break immediately after `StrataStoreHandleShutdown` commits `VALID_SHUTDOWN` (`g_Store.ShutdownCommitArmed == 1`, `g_Store.ShutdownSlotCommitted == 1`, `g_Store.ShutdownInvalidated == 0`).
   - Issue or allow a late `IRP_MJ_WRITE` (or destructive `IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES`) to a persisted volume (`C:` or `D:`) after `VALID_SHUTDOWN` commit (verifying both `PASSIVE_LEVEL` inline invalidation and elevated-IRQL `StrataStorePostShutdownWorkItem` deferral via direct lower `IoCallDriver`, with zero `0x35` / `0xC9` / `0x10D` / IRQL / pool bugchecks): confirm via `kdnet` breakpoint on `strata_drv!StrataStoreInvalidatePostShutdown` that `StrataStoreWriteConsumedOrderedLocked` synchronously overwrites the committed slot to `CONSUMED` + `IRP_MJ_FLUSH_BUFFERS` (`g_Store.ShutdownSlotCommitted == 0`, `g_Store.ShutdownInvalidated == 1`) strictly BEFORE forwarding the late write IRP down the storage stack, and confirm store partition I/O never self-recurses.
   - Let the VM finish rebooting and confirm `strata cbt-store status --json` reports `loadedOnBoot=false`, `strata driver status --json` reports `driver.model1b_loaded_on_boot=false` and `volumes[*].state == "resync-required"` (plain text `strata driver status` shows `RESYNC_REQUIRED` in the `FLAGS` column), and the next backup of the mutated volume fails closed to `mode=resync` (capturing the late write with byte-exact restored SHA-256).
5. **Hard power-off (`Stop-VM -TurnOff`) fails closed to Model 1A `mode=resync`:**
   - From the Hyper-V host, abruptly power off the VM (`Stop-VM -Name <VM> -TurnOff`) and power it back on (`Start-VM -Name <VM>`).
   - Confirm `strata cbt-store status --json` shows `loadedOnBoot=false` (on the prior boot, `strata-drv` independently reads both A/B headers, preserves readable slots on single-slot read error or detaches fail-closed on dual read error, clears any dormant lower-`SlotSeq` `VALID_SHUTDOWN` slot with `CONSUMED(maxSeq)` + `IRP_MJ_FLUSH_BUFFERS` strictly before overwriting and flushing the active `VALID_SHUTDOWN` slot, and performs zero extra writes when the alternate slot is already `CONSUMED`, all before clearing `RESYNC_REQUIRED`), plain text `strata driver status` shows `RESYNC_REQUIRED` in the `FLAGS` column (`volumes[*].state == "resync-required"` in `--json`), and the next `strata backup data` fails closed to `mode=resync` (exact restored SHA-256), then resumes `mode=cbt`.
6. **`DisableTracking=1` passthrough round-trip & post-`NtInitializeRegistry` `ZwFlushKey` durability:**
   - Set `HKLM\SYSTEM\CurrentControlSet\Services\strata_drv\Parameters\DisableTracking = 1` (`REG_DWORD`) and cleanly reboot.
   - Confirm `strata driver status` reports `state: passthrough` and `Parameters\StoreInvalidatedByPassthrough == 1` (written by `StrataBootReinit` with zero raw disk I/O in passthrough; note: if `StrataBootReinit` runs before `smss.exe` invokes `NtInitializeRegistry`, `CmpNoWrite == TRUE` causes `CmFlushKey` to return `STATUS_SUCCESS` and `NtInitializeRegistry` flushes dirty boot cells via `CmpDoFlushAll(TRUE)` before Win32 services start, while post-`NtInitializeRegistry` `IOCTL_STRATA_CHECKIN` / `StrataStoreSyncInvalidatedRegistry` / `STRATA_STORE_ACTION_INVALIDATE` calls flush `SYSTEM` synchronously via `ZwFlushKey`).
   - Also verify immediate hard power-off (`Stop-VM -TurnOff`) right after a post-`NtInitializeRegistry` `StoreInvalidatedByPassthrough` update (e.g. `IOCTL_STRATA_CHECKIN` or `strata cbt-store invalidate` in passthrough) preserves `StoreInvalidatedByPassthrough == 1` on disk across power loss.
   - Write a file on `D:\` while in passthrough, reset `DisableTracking = 0`, and cleanly reboot.
   - Confirm `strata cbt-store status --json` reports `loadedOnBoot=false` (`StoreInvalidatedByPassthrough` cleared + flushed via `ZwFlushKey` after ordered lower-`SlotSeq`-first per-slot `CONSUMED` + flush of any `VALID_SHUTDOWN` slots; if `StoreInvalidatedByPassthrough` remains set into a clean shutdown, `LastChanceShutdown` refuses to emit `VALID_SHUTDOWN` and instead writes + flushes `CONSUMED(SlotSeq)` to `1 - LastSlot` then `LastSlot` with zero heap/file/registry I/O) and the next `strata backup data` runs in `mode=resync` capturing the passthrough-era write.
7. **Whole-disk backup & restore with `PartitionRole::StrataCbtStore`:**
   - Add the GPT disk hosting the 32 MiB CBT store partition as a Disk source and run `strata backup sysdisk`: verify backup succeeds, `layout.json` records the `strataCbtStore` partition entry with `gptTypeGuid = 9b7e52c4-3f8a-4d61-a82e-1c4f7b90e352`, and `strata-zfsd` creates NO child dataset for it.
   - Materialize a full VHDX (`strata browse sysdisk latest --out C:\Temp\sysdisk.vhdx --no-mount --verify`) or perform a Full bare-metal disk restore to a spare VHDX: verify the recreated GPT contains the `strataCbtStore` partition with the same Type GUID, a fresh Partition GUID, and all-zero partition contents; verify offline Delta disk restore invalidates any co-resident `strataCbtStore` `VALID_SHUTDOWN` headers lower-`SlotSeq`-first with per-slot flush before linearly zeroing and flushing the partition; and verify that while a read-only `strata browse sysdisk` VHDX is attached, a concurrent volume or offline disk restore still succeeds cleanly (read-only slot pre-check skips already-zeroed/`CONSUMED` stores without opening RW, while still failing closed if a read-only disk holds a live `VALID_SHUTDOWN` slot).
8. **Manual invalidation escape hatch (attached + detached power-loss durability) & clean disable (`clear`):**
   - Run `strata cbt-store invalidate` with the store partition attached (verifies `1 - LastSlot` then `LastSlot` overwritten to `CONSUMED` with per-slot `IRP_MJ_FLUSH_BUFFERS` cleanly and `StoreInvalidatedByPassthrough = 0` flushed via `ZwFlushKey`).
   - Verify detached-store `ZwFlushKey` power-loss durability: on a dedicated SCSI store VHDX (`$StoreVhdx`) holding a `VALID_SHUTDOWN` slot from a clean shutdown (detached before boot with `MesaStrata` stopped so `StoreInvalidatedByPassthrough == 0` and `ActiveBinding == NULL`, or hot-detached via `Remove-VMHardDiskDrive` while `StoreInvalidatedByPassthrough == 0`), run `strata cbt-store invalidate` (persisting `StoreInvalidatedByPassthrough = 1` synchronously via `ZwFlushKey`) and **immediately** issue `Stop-VM -Name $VM -TurnOff` (inside the ~5s CM lazy-flush window). Re-attach `$StoreVhdx` and boot: confirm `StoreInvalidatedByPassthrough == 1` survived power loss on disk, causing `strata-drv` to reject the stale `VALID_SHUTDOWN` slot (`loadedOnBoot=false`, slot overwritten to `CONSUMED`) and force `mode=resync`.
   - Run `strata cbt-store clear` (verifies same ordered non-`LastSlot`-first per-slot `CONSUMED` + flush before `StrataDeleteStoreParams()` + `ZwFlushKey`), verify `strata cbt-store status --json` reports `configured=false`, `bound=false` (plain text: `configured: false`, `bound: false`), reboot (or hard power-off) and confirm the system reverts cleanly to Model 1A (`configured=false`, `loadedOnBoot=false` in `--json` / `loaded_on_boot: false` in text, `mode=resync` after reboot).

```powershell
# On Hyper-V host (reuses Invoke-VM and Restart-StrataVM defined in Milestone 4 above;
# assumes configured 'sysdisk' Disk source covering C: and 'data' Volume source on GPT disk D:\
# with >= 32 MiB free space on Disk 1):
function Wait-StrataVMReady([int]$TimeoutSec = 180) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    Wait-VM -Name $VM -For Heartbeat -Timeout $TimeoutSec
    while ((Get-Date) -lt $deadline) {
        try {
            $ready = Invoke-Command -VMName $VM -Credential $Cred -ErrorAction Stop -ScriptBlock {
                $svc = Get-Service MesaStrata -ErrorAction SilentlyContinue
                if ($svc -and $svc.StartType -eq 'Automatic') { return ($svc.Status -eq 'Running') }
                $true
            }
            if ($ready) { return }
        } catch {}
        Start-Sleep -Seconds 2
    }
    throw "Timed out waiting for VM '$VM' to become ready"
}

# 1–3. Verify LoadOrderGroup=Filter (plus kdnet `!devstack` on C: PDO confirming strata_drv above
#      volsnap), create 32 MiB raw GPT partition, bind Model 1B store, baseline CBT on C: & D:\,
#      write pre-reboot marker files on both volumes:
$preHashes = Invoke-VM {
    $grp = (Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\strata_drv).Group
    if ($grp -ne 'Filter') { throw "Expected strata_drv LoadOrderGroup=Filter, got '$grp'" }

    $storeTypeGuid = "{9B7E52C4-3F8A-4D61-A82E-1C4F7B90E352}"
    $p = New-Partition -DiskNumber 1 -Size 32MB -GptType $storeTypeGuid
    $partGuid = $p.Guid
    Write-Host "Created Model 1B store partition: $partGuid"

    Invoke-Native { & "$bin\strata.exe" cbt-store bind --partition-guid $partGuid } | Out-Host
    Invoke-Native { & "$bin\strata.exe" cbt-store status --json } | Out-Host
    Invoke-Native { & "$bin\strata.exe" driver status --json } | Out-Host

    Invoke-Native { & "$bin\strata.exe" backup data } | Out-Host
    Invoke-Native { & "$bin\strata.exe" backup sysdisk } | Out-Host
    New-Item -ItemType Directory -Force -Path C:\Temp | Out-Null
    Set-Content C:\Temp\pre-reboot.bin "c-before-clean-reboot-$(Get-Date -Format o)"
    Set-Content D:\pre-reboot.bin "d-before-clean-reboot-$(Get-Date -Format o)"
    @{
        CPre = (Get-FileHash C:\Temp\pre-reboot.bin -Algorithm SHA256).Hash
        DPre = (Get-FileHash D:\pre-reboot.bin -Algorithm SHA256).Hash
    }
}
Restart-StrataVM

# 3 (cont.). After clean cold reboot: verify loadedOnBoot=true (zero post-shutdown invalidations),
#            mode=cbt on both C: (sysdisk) and D:\, restore post-reboot CBT backups to VHDX/target
#            volumes, assert chkdsk /scan passes with 0 errors and byte-exact SHA-256 on all markers:
Invoke-VM {
    param($Pre)
    $st = (Invoke-Native { & "$bin\strata.exe" cbt-store status --json }) | ConvertFrom-Json
    if (-not ($st.configured -and $st.bound -and $st.loadedOnBoot -and $st.slotSeq -ge 1 -and $st.persistedVolumes -ge 2)) {
        throw "Expected Model 1B loadedOnBoot=true across C: and D: after clean reboot: $($st | ConvertTo-Json -Compress)"
    }
    Set-Content C:\Temp\post-reboot.bin "c-after-clean-reboot-$(Get-Date -Format o)"
    Set-Content D:\post-reboot.bin "d-after-clean-reboot-$(Get-Date -Format o)"
    $cPost = (Get-FileHash C:\Temp\post-reboot.bin -Algorithm SHA256).Hash
    $dPost = (Get-FileHash D:\post-reboot.bin -Algorithm SHA256).Hash

    $bData = Invoke-Native { & "$bin\strata.exe" backup data }; Write-Host $bData
    if ($bData -notmatch 'mode=cbt') { throw "Expected mode=cbt on D: after clean Model 1B reboot: $bData" }
    $bSys = Invoke-Native { & "$bin\strata.exe" backup sysdisk }; Write-Host $bSys
    if ($bSys -notmatch 'mode=cbt') { throw "Expected mode=cbt on disk:system (C:) after clean Model 1B reboot: $bSys" }

    # Materialize post-reboot sysdisk VHDX and restore data volume to verify chkdsk /scan + SHA-256:
    $vhdx = "C:\Temp\sysdisk-post-reboot.vhdx"
    Remove-Item -Force -ErrorAction SilentlyContinue $vhdx
    Invoke-Native { & "$bin\strata.exe" browse sysdisk latest --out $vhdx --no-mount --verify } | Out-Host
    $img = Mount-DiskImage -ImagePath $vhdx -PassThru
    try {
        $cPart = Get-Partition -DiskNumber ($img | Get-Disk).Number | Where-Object { $_.Size -gt 1GB -and $_.DriveLetter } | Select-Object -First 1
        if (-not $cPart) {
            $cPart = Get-Partition -DiskNumber ($img | Get-Disk).Number | Where-Object { $_.Size -gt 1GB } | Select-Object -First 1
            $cPart | Add-PartitionAccessPath -AssignDriveLetter
            $cPart = Get-Partition -DiskNumber $cPart.DiskNumber -PartitionNumber $cPart.PartitionNumber
        }
        $dl = $cPart.DriveLetter
        Invoke-Native { chkdsk "${dl}:" /scan } | Out-Host
        if ((Get-FileHash "${dl}:\Temp\pre-reboot.bin" -Algorithm SHA256).Hash -ne $Pre.CPre) { throw "C: pre-reboot SHA-256 mismatch" }
        if ((Get-FileHash "${dl}:\Temp\post-reboot.bin" -Algorithm SHA256).Hash -ne $cPost) { throw "C: post-reboot SHA-256 mismatch" }
    } finally {
        Dismount-DiskImage -ImagePath $vhdx
    }
    # Restore 'data' latest to spare target volume (e.g. X:\), run `chkdsk X: /scan`, and assert
    # X:\pre-reboot.bin == $Pre.DPre and X:\post-reboot.bin == $dPost.
} -ArgumentList $preHashes

# 4. Negative check (run with kdnet attached): break after StrataStoreHandleShutdown commits
#    VALID_SHUTDOWN, trigger a late write to a persisted volume, confirm StrataStoreInvalidatePostShutdown
#    synchronously writes + flushes CONSUMED before forwarding the write IRP, and verify loadedOnBoot=false
#    + mode=resync on the subsequent boot.

# 5. Hard power-off fails closed to Model 1A mode=resync:
Stop-VM -Name $VM -TurnOff
Start-VM -Name $VM
Wait-StrataVMReady
Invoke-VM {
    $stHard = (Invoke-Native { & "$bin\strata.exe" cbt-store status --json }) | ConvertFrom-Json
    if ($stHard.loadedOnBoot) { throw "Hard power-off MUST fail closed (loadedOnBoot=false)" }
    $bHard = Invoke-Native { & "$bin\strata.exe" backup data }; Write-Host $bHard
    if ($bHard -notmatch 'mode=resync') { throw "Expected mode=resync after hard power-off: $bHard" }
}

# 6. Passthrough round-trip guard (DisableTracking=1 -> reboot -> mutate -> DisableTracking=0 -> reboot):
Invoke-VM {
    Set-ItemProperty -Path HKLM:\SYSTEM\CurrentControlSet\Services\strata_drv\Parameters -Name DisableTracking -Type DWord -Value 1
}
Restart-StrataVM
Invoke-VM {
    $inv = (Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\strata_drv\Parameters).StoreInvalidatedByPassthrough
    if ($inv -ne 1) { throw "Expected StoreInvalidatedByPassthrough=1 in passthrough, got $inv" }
    Set-Content D:\during-passthrough.txt "dirty-in-passthrough"
    Set-ItemProperty -Path HKLM:\SYSTEM\CurrentControlSet\Services\strata_drv\Parameters -Name DisableTracking -Type DWord -Value 0
}
Restart-StrataVM
Invoke-VM {
    $stPass = (Invoke-Native { & "$bin\strata.exe" cbt-store status --json }) | ConvertFrom-Json
    if ($stPass.loadedOnBoot) { throw "Passthrough round-trip MUST fail closed (loadedOnBoot=false)" }
    $bPass = Invoke-Native { & "$bin\strata.exe" backup data }; Write-Host $bPass
    if ($bPass -notmatch 'mode=resync') { throw "Expected mode=resync after passthrough round-trip: $bPass" }

    # 8. Escape hatch (attached invalidate; for detached-store ZwFlushKey durability, hot-detach $StoreVhdx
    #    after clean shutdown/boot while StoreInvalidatedByPassthrough=0, run `strata cbt-store invalidate`,
    #    immediately `Stop-VM -Name $VM -TurnOff`, re-attach $StoreVhdx, start VM, and confirm loadedOnBoot=false
    #    + mode=resync) & clean revert to Model 1A:
    Invoke-Native { & "$bin\strata.exe" cbt-store invalidate } | Out-Host
    Invoke-Native { & "$bin\strata.exe" cbt-store clear } | Out-Host
    Invoke-Native { & "$bin\strata.exe" cbt-store status } | Out-Host
}
```

Expected: WDK `/analyze` (`DriverRecommendedRules.ruleset`), CodeQL, WDF Verifier (`Wdf\VerifierOn = 1`), and Driver Verifier `0x020009BB` pass with zero errors/bugchecks (including zero `0xC9` I/O Manager or IRQL violations) across shutdown, post-shutdown invalidation/deferral, boot load, and `StrataFlushRegistryKey` (`ZwFlushKey`); `kdnet` `!devstack` confirms `strata_drv` remains strictly above `volsnap` on `C:` under `LoadOrderGroup = Filter`; clean cold reboot (`Restart-Computer -Force`) preserves `mode=cbt` with `loadedOnBoot=true` and zero post-shutdown invalidations across BOTH `disk:system` (`C:`) and `D:\`, and restored post-reboot `mode=cbt` backups pass `chkdsk /scan` with 0 errors and byte-exact SHA-256 on pre-reboot and post-reboot marker files; a late write arriving after `VALID_SHUTDOWN` commit synchronously overwrites the slot to `CONSUMED` + `IRP_MJ_FLUSH_BUFFERS` strictly before forwarding and forces `mode=resync` on next boot; hard power-off and `DisableTracking=1` passthrough round-trip (including ordered lower-`SlotSeq`-first per-slot `CONSUMED` flush, `StoreInvalidatedByPassthrough` clean-shutdown slot clearing, and immediate `Stop-VM -TurnOff` durability of post-`NtInitializeRegistry` `StoreInvalidatedByPassthrough` updates) both fail closed to `mode=resync`; Disk backups preserve `strataCbtStore` geometry in `layout.json` while skipping volatile raw data upload, recreating it zeroed with a fresh Partition GUID on Full restore and zeroing co-resident `strataCbtStore` partitions on Delta restore; and detached-store `strata cbt-store invalidate` followed immediately by `Stop-VM -TurnOff` persists `StoreInvalidatedByPassthrough=1` on disk across power loss (failing closed on re-attach), while `clear` reverts cleanly to Model 1A.

Latest result: not run yet.
