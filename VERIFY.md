# VERIFY

Checks the dev sandbox can't run. Each entry lists what it checks and why the sandbox can't, the exact commands, the expected results and the latest result. Run commands from the repository root on `staging`.

## Real-ZFS backup, restore and isolation

Checks the whole dataset path on real OpenZFS 2.4.4: Option C TLS 1.3 Server-RPK (`X25519MLKEM768` + AES-256-GCM) with prefix-locked `SignTlsServerVerify` IPC and `zfsd`-enforced Ed25519 auth (key rotation, zero per-client lockout, `Role::RestoreOnly` via offline `recoveryPublicKeys` and `strata-server restore-token` / `revoke` over `admin.sock`), libzfs_core calls (including `lzc_get_holds`, retryable init, and retention destroying the rest when another tool holds one of its snapshots), killable `Job::Child` restore `zfs send`, `zfs allow` delegation (including preservation across `restore --replace`), systemd hardening and socket activation of `strata-zfsd` (`zfsd.sock` + `admin.sock`), `strata-netd` front-door acceptor + seccomp-sandboxed `--worker` split, hardened non-root `strata-stale.service`, ZFS-side client signing (`strata-client-net@` holding zero keys), the standalone seccomp-sandboxed `strata-zvalidate` child process (and dropped to `nobody` during `strata restore`), real `zfs send` streams through `strata-zvalidate` (including raw encrypted OpenZFS 2.4.4 `NV_ENCODE_NATIVE` `DRR_BEGIN` streams gated by `allowRaw` with wire zstd disabled), and `volmode=none` (no `/dev/zvol` nodes for received zvols). The sandbox has no KVM and no ZFS kernel module, so it runs these paths only against the fake ZFS.

```sh
nix build -L .#checks.x86_64-linux.vm-backup-restore
```

Expected: exit status 0, and the log shows every subtest finishing: tree and isolation properties (`server.pub` / `strata-server pubkey --server`), first backup is full, incrementals/holds/retention (the backup interval read from real `systemd-analyze` output under `TZ=UTC`), zvol source, raw send (`NV_ENCODE_NATIVE` `crypt_keydata` validated through `strata-zvalidate` on backup and restore), snapshotPattern mode, list and restore, replace (busy original refused, properties and `zfs allow` delegations carried, original kept with `canmount=noauto`), server status and non-root `strata-stale.service`, rebase onto an older snapshot (independent `home.g<N>` sibling with zero server clones/promotes, abandoned dataset destroyed after pruning), privilege split (`strata-zfsd`, `strata-netd`, `strata-backup@`, zero `LoadCredential` on `strata-client-net@`), wrong key fails without lockout, key rotation, and `Role::RestoreOnly` enforcement for offline recovery keys and ephemeral `restore-token` (including immediate revocation).

Latest result: not run yet.

## Power cuts and resume on real ZFS

Checks that real `receive_resume_token` state survives a server power cut and a client power cut mid-stream, that the client decodes and resumes it with `lzc_send_resume`, and that the result restores byte for byte. The sandbox can't crash a kernel holding a real pool; the fake ZFS only approximates resumable receives.

```sh
nix build -L .#checks.x86_64-linux.vm-crash-resume
```

Expected: exit status 0; subtests "server power cut mid-stream leaves resumable state", "client power cut during the resumed run", "next run resumes and completes" and "restored data matches" all finish. The third run may wait up to about two minutes for TCP keepalive to close the half-open connection the client's power cut left on the server.

Latest result: not run yet.
