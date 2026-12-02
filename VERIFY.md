# VERIFY

Checks the dev sandbox cannot run (no Nix daemon, no KVM, no real OpenZFS kernel module). Run commands from the repository root on `staging`.

Quick full NixOS KVM suite:

```sh
nix build -L .#checks.x86_64-linux.{fmt,clippy,package,vm-backup-restore,vm-crash-resume}
```

Devbox baseline verified in the sandbox (Linux userspace + fake ZFS + Windows cross-check):
`cargo fmt --all -- --check`, `rustfmt --check --edition 2024 $(find crates fuzz -name '*.rs')`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo clippy --workspace --all-targets --features strata-zfs/lzc,strata-zfsd/lzc,strata-client/lzc -- -D warnings`, `cargo test --workspace`, `cargo check -p strata-proto -p strata-blockio --target x86_64-pc-windows-gnu`, `cargo check --manifest-path fuzz/Cargo.toml`.

## Nix package, clippy (with `lzc`) and pure offline build

Verifies pure offline Nix builds (`aws-lc-sys`, `zstd-sys`, `libzfs_core`/`libnvpair`), all eight binaries installed in `$out/bin/` (`strata`, `strata-init`, `strata-mountd`, `strata-netd`, `strata-open`, `strata-server`, `strata-zfsd`, `strata-zvalidate`), `fmt`, and `clippy` with and without `strata-zfs/lzc,strata-zfsd/lzc,strata-client/lzc`. The dev sandbox has no Nix daemon.

```sh
nix build -L .#checks.x86_64-linux.{fmt,clippy,package}
```

Expected: exit status 0 for all three checks; `$out/bin/` of `package` contains all eight executables.

Latest result: not run yet.

## Real-ZFS backup, restore, PR `#18861` overlay and isolation

Verifies the full dataset path on real OpenZFS 2.4.4 with the `nix/patches/openzfs-18861-receive-spill-oob.patch` kernel module overlay (`boot.zfs.modulePackage`): Option C TLS 1.3 Server-RPK (`X25519MLKEM768` + AES-256-GCM) with prefix-locked `SignTlsServerVerify` IPC, `zfsd`-enforced Ed25519 auth (key rotation, wrong key and wrong server pin rejection without lockout, `Role::RestoreOnly` via offline `recoveryPublicKeys` and `strata-server restore-token` / `revoke` over `admin.sock`), `libzfs_core` calls (`lzc_get_holds`, retryable init, partial-failure retention destroy), killable `Job::Child` restore `zfs send`, `zfs allow` delegation preservation and local `zfs promote` on incremental clone `restore --replace`, systemd hardening of `strata-zfsd`, `strata-netd` (+ `--worker` seccomp), `strata-backup@`, `strata-client-net@` (zero keys), and non-root `strata-stale.service` (textfile metrics with `utils.escapeSystemdExecArgs`), `randomizedDelaySec` / `staleAfter` / `TZ=UTC` interval reporting, full + incremental + resumed raw encrypted OpenZFS 2.4.4 `NV_ENCODE_NATIVE` streams, `strata-zvalidate` exit codes (`0`/`1`/`2`) and malformed-stream rejection leaving zero `%recv` state, independent-sibling `<source>.g<N>` rebase (`origin == "-"`), and `volmode=none` (no `/dev/zvol` nodes). The sandbox has no KVM and no ZFS kernel module.

```sh
nix build -L .#checks.x86_64-linux.vm-backup-restore
```

Expected: exit status 0 with every subtest passing: tree and isolation properties (including `logbias=latency` on `ds`), first backup full, incrementals/holds/retention (`strata:interval == 3900`), zvol source (`staleAfter` -> `21600`, no `/dev/zvol`), raw encrypted full/incremental/resumed sends, `strata-zvalidate` stream rejection, `snapshotPattern` mode, list and restore, replace (busy refusal, `home` replace + post-replace backup, incremental clone `snaps` replace + `promote` + `zfs destroy -r <old>` + post-replace backup), server status and non-root `strata-stale.service` textfile (`0644`), independent-sibling rebase and old-branch removal, privilege split, and wrong key / wrong server pin / key rotation / `Role::RestoreOnly` enforcement.

Latest result: not run yet.

## Real-ZFS `strata-mountd`, `strata-open` & Model B block storage (pending NixOS VM wiring in M2 Step 4)

Verifies on a real OpenZFS 2.4.4 kernel module and Linux KVM guest: `strata-mountd` socket activation (`SO_PEERCRED` rejecting non-`strata-zfs`/non-root callers, strict dataset allowlist for `<pool>/strata/<client>/blk/<source>[.g<N>]` and `<pool>/strata/_clones/<id>`, `fstatfs` `ZFS_SUPER_MAGIC = 0x2fc12fc1` check, `fchown`/`fchmod(0700)` on `dir_fd`, `SCM_RIGHTS` fd passing, `Unmount`, `SweepClones`), non-root `strata-zfs` creating `<client>/blk/<source>` (`zfs create -u` with delegated `recordsize=64K/128K`, `direct=disabled`, `compression=zstd-3`, `checksum=blake3`, `dedup=off/on`), root-owned `strata-mountd` setting `canmount=noauto,readonly=on,mountpoint=/run/strata-mountd/<id>` for `_clones/*`, `O_DIRECT` + `direct=disabled` (`DMU_UNCACHEDIO`) writes and `FALLOC_FL_PUNCH_HOLE` discards via `BlockStore::open_at(dir_fd)`, `0400` read-only file modes between sessions, crash-resume `rebuild_l1_from_l0()`, independent-sibling block rebase via RO clone + `copy_to()`, and `strata-open` socket activation (`SO_PEERCRED` allowing only `strata`/root, real `/sys/dev/block` removable-bus refusal, unmounted raw block device `BLKGETSIZE64`, mounted LVM `lvcreate -s` + `lvremove -f`, bounded 5s `FIFREEZE` -> `memfd` -> `FITHAW` on tiny non-root `ext4`/`xfs`, `vfat` ESP `syncfs` + live raw read, ZFS-hosted file `mount -t zfs <ds>@<snap>` RO + unconditional cleanup on client disconnect, and btrfs subvolume snapshot fallback). The sandbox has no real OpenZFS kernel module, LVM, or root mount/freeze privileges.

Latest result: pending NixOS server/client module + KVM test wiring (M2 Step 4).

## Power cuts and resume on real ZFS

Verifies that real `receive_resume_token` state survives a server power cut and a client power cut mid-stream (160 MiB transfer shaped at 40 mbit via `tc tbf`, polling `zfs get used` instead of sleeps, with clean post-crash `zpool import` and zero 60s boot stall), that the resume token advances (`tok2 != tok1`) after server cleanup, that `lzc_send_resume` completes the transfer, and that the restored dataset matches byte for byte. The sandbox cannot crash a kernel holding a real pool.

```sh
nix build -L .#checks.x86_64-linux.vm-crash-resume
```

Expected: exit status 0; subtests "server power cut mid-stream leaves resumable state", "client power cut during the resumed run advances the resume token", "next run resumes and completes", and "restored data matches" all pass.

Latest result: not run yet.
