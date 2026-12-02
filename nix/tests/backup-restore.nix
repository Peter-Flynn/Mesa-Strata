# Real ZFS end to end: Option C TLS 1.3 Server-RPK + Ed25519 auth, dataset/zvol/file/device
# backups, strata-mountd dir_fd + strata-open tiered capture, incrementals, holds, retention,
# server isolation properties, raw encrypted full/incremental/resumed sends, strata-zvalidate
# stream rejection, listing, full + delta restore, incremental clone replace with promote +
# delegation preservation, independent-sibling dataset & block rebase, non-root stale check,
# key rotation, wrong key / wrong server pin rejection without lockout, and Role::RestoreOnly.
self:
{ lib, ... }:
let
  # Test-only Ed25519 keypairs for the NixOS KVM VM test.
  serverPriv = "ed25519-priv:38722772d13334c0161c211d1716b07f8629c1c24d10b5e02b2668a75fb54b63";
  serverPub = "ed25519:eaf45236c9cda0a5f189980351a8a5d4055dd36e02e88f9084f5a33724fe157a";
  clientPriv1 = "ed25519-priv:0a5a13da17f6a431a26f334606ad9da8f8feed62eac9d28dde2dace0865c2a13";
  clientPub1 = "ed25519:f6962a47ca48fa841d1bdcda057c7d2fb26e18c08e4a9662ea4bd2c60e85e5d6";
  clientPriv2 = "ed25519-priv:771df8ff4292bb4c0f1c84f413ef55079f58ec5f942faf4bad4a1802d852ebdb";
  clientPub2 = "ed25519:71d7c9a32ef63a3c218ffe2dbcbb28dc3127a138a12877b77bf083d52a32a795";
  recoveryPriv = "ed25519-priv:02ef534835e7d6bcfc8c5e954bda61bd9785d18f34e2ac7adc47f45ceffbee48";
  recoveryPub = "ed25519:20ee230cf837dbe7e9c453b690d7ca95121e4f6e4bc45e7e92ee915881b695db";

  zfsNode =
    { pkgs, ... }:
    {
      virtualisation.emptyDiskImages = [ 2048 ];
      virtualisation.memorySize = 2048;
      boot.supportedFilesystems = [ "zfs" ];
      boot.zfs.devNodes = "/dev/disk/by-uuid";
      boot.zfs.forceImportRoot = false;
      environment.systemPackages = [
        pkgs.diffutils
        pkgs.jq
      ];
    };
in
{
  name = "strata-backup-restore";

  nodes = {
    server =
      { ... }:
      {
        imports = [
          self.nixosModules.server
          zfsNode
        ];
        networking.hostId = "5e1f0001";
        systemd.tmpfiles.rules = [ "d /var/lib/strata-metrics 0755 strata-zfs strata-zfs -" ];
        services.strata.server = {
          enable = true;
          pool = "tank";
          openFirewall = true;
          serverKeyFile = "/var/lib/strata-test/server.key";
          defaults = {
            keep = 3;
            dailies = 0;
          };
          staleCheck.textfile = "/var/lib/strata-metrics/strata.prom";
          clients.client = {
            publicKeys = [
              clientPub1
              clientPub2
            ];
            recoveryPublicKeys = [ recoveryPub ];
            allowRaw = [ "secret" ];
            blockSources.rawdev.recordsize = 131072;
          };
        };
      };

    client =
      { pkgs, ... }:
      {
        imports = [
          self.nixosModules.client
          zfsNode
        ];
        networking.hostId = "5e1f0002";
        boot.kernelModules = [ "loop" ];
        environment.systemPackages = [
          pkgs.dosfstools
          pkgs.e2fsprogs
        ];
        environment.etc."strata-client1.key" = {
          text = "${clientPriv1}\n";
          mode = "0400";
        };
        environment.etc."strata-client2.key" = {
          text = "${clientPriv2}\n";
          mode = "0400";
        };
        environment.etc."strata-recovery.key" = {
          text = "${recoveryPriv}\n";
          mode = "0400";
        };
        services.strata.client = {
          enable = true;
          server = "server:7420";
          serverPublicKey = serverPub;
          name = "client";
          keyFile = "/etc/strata-client1.key";
          compression = "fast";
          sources = {
            home = {
              dataset = "rpool/home";
              interval = "hourly";
            };
            vol = {
              dataset = "rpool/vol";
              staleAfter = "12h";
            };
            secret = {
              dataset = "rpool/secret";
              raw = true;
            };
            snaps = {
              dataset = "rpool/snaps";
              createSnapshots = false;
              snapshotPattern = "autosnap_*_hourly";
            };
            vmimg = {
              file = "/rpool/files/vm.img";
              interval = "hourly";
            };
            rawdev = {
              device = "/dev/loop0";
            };
            espdev = {
              device = "/dev/loop1";
            };
          };
        };
      };
  };

  testScript = ''
    import base64
    import os
    import tempfile

    start_all()
    for m in (server, client):
        m.wait_for_unit("multi-user.target")

    server.succeed("zpool create -o feature@blake3=enabled tank /dev/vdb")
    server.succeed(
        "install -d -m 0755 /var/lib/strata-test",
        "printf '%s\n' '${serverPriv}' > /var/lib/strata-test/server.key",
        "chown strata-zfs:strata-zfs /var/lib/strata-test/server.key",
        "chmod 0600 /var/lib/strata-test/server.key",
    )
    server.succeed("systemctl restart strata-init")

    with subtest("tree and isolation properties"):
        server.succeed("zfs list tank/strata/_server tank/strata/_clones tank/strata/client/ds tank/strata/client/blk")
        assert server.succeed("zfs get -H -o value volmode tank/strata").strip() == "none"
        assert server.succeed("zfs get -H -o value canmount tank/strata").strip() == "off"
        assert server.succeed("zfs get -H -o value checksum tank/strata").strip() == "blake3"
        assert server.succeed("zfs get -H -o value logbias tank/strata/client/ds").strip() == "latency"
        assert server.succeed("zfs get -H -o value logbias tank/strata/client/blk").strip() == "throughput"
        assert server.succeed("cat /var/lib/strata/server/server.pub").strip() == "${serverPub}"
        assert server.succeed("strata-server pubkey --server").strip() == "${serverPub}"
        perms = server.succeed("zfs allow tank/strata")
        for p in [
            "create",
            "destroy",
            "mount",
            "receive",
            "send",
            "snapshot",
            "rollback",
            "clone",
            "hold",
            "release",
            "userprop",
            "readonly",
            "recordsize",
            "compression",
            "checksum",
            "dedup",
            "direct",
        ]:
            assert p in perms, f"{p} not delegated: {perms}"

    client.succeed(
        "zpool create rpool /dev/vdb",
        "zfs create rpool/home",
        "zfs create rpool/snaps",
        "zfs create rpool/files",
        "zfs create -V 64M rpool/vol",
        "echo strata-test-passphrase | zfs create -o encryption=on -o keyformat=passphrase -o keylocation=prompt rpool/secret",
        "echo classified > /rpool/secret/f",
        "udevadm settle",
        "dd if=/dev/urandom of=/rpool/home/a bs=1M count=20",
        "echo hello > /rpool/home/b",
        "dd if=/dev/urandom of=/dev/zvol/rpool/vol bs=1M count=16 conv=fsync",
        "dd if=/dev/urandom of=/rpool/files/vm.img bs=1M count=2 status=none",
        "dd if=/dev/urandom of=/rpool/files/vm.img bs=1M seek=4 count=4 conv=notrunc status=none",
        "chmod 0600 /rpool/files/vm.img",
        "touch -d '10 seconds ago' /rpool/files/vm.img",
        "truncate -s 32M /var/tmp/raw-ext4.img",
        "losetup /dev/loop0 /var/tmp/raw-ext4.img",
        "mkfs.ext4 -q -F /dev/loop0",
        "mkdir -p /mnt/ext4-test /mnt/ext4-check",
        "mount /dev/loop0 /mnt/ext4-test",
        "echo hello-ext4 > /mnt/ext4-test/data.txt",
        "dd if=/dev/urandom of=/mnt/ext4-test/blob bs=1M count=2 status=none",
        "truncate -s 16M /var/tmp/raw-vfat.img",
        "losetup /dev/loop1 /var/tmp/raw-vfat.img",
        "mkfs.vfat /dev/loop1",
        "mkdir -p /mnt/esp-test /mnt/esp-check",
        "mount /dev/loop1 /mnt/esp-test",
        "dd if=/dev/urandom of=/mnt/esp-test/boot.efi bs=1M count=1 status=none",
        "sync",
        "systemctl restart strata-client-init",
    )

    with subtest("first backup is full"):
        client.succeed("systemctl start strata-backup@home.service")
        out = client.succeed("strata snapshots home")
        assert "-g1" in out, out
        server.succeed("zfs list -t snapshot tank/strata/client/ds/home")
        assert server.succeed("zfs get -H -o value readonly tank/strata/client/ds/home").strip() == "on"
        assert server.succeed("zfs get -H -o value mounted tank/strata/client/ds/home").strip() == "no"
        assert client.succeed("zfs list -H -t snapshot -o name rpool/home").strip() == ""
        assert "#strata_home_G_" in client.succeed("zfs list -H -t bookmark -o name rpool/home")

    with subtest("incrementals, holds and retention"):
        for i in range(4):
            client.succeed(f"echo {i} >> /rpool/home/b")
            client.succeed("systemctl start strata-backup@home.service")
        snaps = server.succeed("zfs list -H -t snapshot -o name -s createtxg tank/strata/client/ds/home").split()
        assert len(snaps) == 3, snaps
        assert snaps[-1].endswith("-g5"), snaps
        held = server.succeed(f"zfs holds -H {' '.join(snaps)}")
        assert held.count("strata-base") == 1 and snaps[-1] in held, held
        assert server.succeed(f"zfs get -H -o value strata:gen {snaps[-1]}").strip() == "5"
        # hourly (3600s under TZ=UTC) + default randomizedDelaySec (5min = 300s) = 3900s.
        assert server.succeed(f"zfs get -H -o value strata:interval {snaps[-1]}").strip() == "3900"
        server.succeed(f"zfs hold other {snaps[0]}")
        for i in range(2):
            client.succeed(f"echo held{i} >> /rpool/home/b", "systemctl start strata-backup@home.service")
        after = server.succeed("zfs list -H -t snapshot -o name -s createtxg tank/strata/client/ds/home").split()
        assert after[0] == snaps[0] and len(after) == 4 and after[-1].endswith("-g7"), after
        server.succeed(f"zfs release other {snaps[0]}")

    with subtest("zvol source: received, no device node, staleAfter wired"):
        client.succeed("systemctl start strata-backup@vol.service")
        assert server.succeed("zfs get -H -o value type tank/strata/client/ds/vol").strip() == "volume"
        vsnap = server.succeed("zfs list -H -t snapshot -o name tank/strata/client/ds/vol").strip()
        assert server.succeed(f"zfs get -H -o value strata:interval {vsnap}").strip() == "21600"
        server.succeed("udevadm settle")
        server.fail("ls /dev/zvol/tank")
        server.fail("ls /dev/zd0")

    with subtest("raw encrypted sends (full, incremental, and resumed) stay encrypted on the server"):
        client.succeed("systemctl start strata-backup@secret.service")
        assert server.succeed("zfs get -H -o value encryption tank/strata/client/ds/secret").strip() != "off"
        assert server.succeed("zfs get -H -o value keystatus tank/strata/client/ds/secret").strip() == "unavailable"
        client.succeed("echo secret-inc > /rpool/secret/f2", "systemctl start strata-backup@secret.service")
        assert len(server.succeed("zfs list -H -t snapshot -o name tank/strata/client/ds/secret").split()) == 2
        # Seed a real interrupted raw incremental receive on the server and resume it through Strata.
        bm = client.succeed("zfs list -H -t bookmark -o name rpool/secret").strip()
        client.succeed(
            "dd if=/dev/urandom of=/rpool/secret/big bs=1M count=8 status=none",
            "zfs snapshot rpool/secret@strata_secret_20261202T000000Z",
            f"zfs send -L -c -w -i {bm} rpool/secret@strata_secret_20261202T000000Z | head -c 524288 > /tmp/raw-part.zfs",
            "test $(stat -c %s /tmp/raw-part.zfs) -eq 524288",
        )
        raw_b64 = client.succeed("base64 -w0 /tmp/raw-part.zfs").strip()
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(base64.b64decode(raw_b64))
            host_raw = tf.name
        try:
            server.copy_from_host(host_raw, "/tmp/raw-part.zfs")
        finally:
            os.unlink(host_raw)
        server.fail(
            "zfs receive -s -u -o readonly=on tank/strata/client/ds/secret@strata-20261202T000000Z-g3 < /tmp/raw-part.zfs"
        )
        assert server.succeed("zfs get -H -o value receive_resume_token tank/strata/client/ds/secret").strip() != "-"
        client.succeed("systemctl start strata-backup@secret.service")
        client.succeed("journalctl -u strata-backup@secret.service | grep -q resuming")
        assert server.succeed("zfs get -H -o value receive_resume_token tank/strata/client/ds/secret").strip() == "-"
        client.succeed("strata restore secret latest --target rpool/secret-restored")
        client.succeed("echo strata-test-passphrase | zfs load-key rpool/secret-restored", "zfs mount rpool/secret-restored")
        client.succeed("diff -r /rpool/secret /rpool/secret-restored")

    with subtest("strata-zvalidate rejects malformed and unauthorized raw streams with zero partial state"):
        hsnap = server.succeed("zfs list -H -t snapshot -o name -s createtxg tank/strata/client/ds/home").split()[-1]
        ssnap = server.succeed("zfs list -H -t snapshot -o name -s createtxg tank/strata/client/ds/secret").split()[-1]
        server.succeed(f"zfs send {hsnap} > /tmp/good.zfs")
        server.succeed("strata-zvalidate --fromguid 0 < /tmp/good.zfs > /dev/null")
        rc, _ = server.execute("head -c 4096 /tmp/good.zfs | strata-zvalidate --fromguid 0 > /dev/null")
        assert rc == 2, f"expected truncated exit 2, got {rc}"
        server.succeed("cp /tmp/good.zfs /tmp/bad-cksum.zfs")
        sz = int(server.succeed("stat -c %s /tmp/bad-cksum.zfs").strip())
        server.succeed(
            f"printf '\\xde\\xad\\xbe\\xef\\xde\\xad\\xbe\\xef' | dd of=/tmp/bad-cksum.zfs bs=1 seek={sz - 296} count=8 conv=notrunc status=none"
        )
        rc, _ = server.execute("strata-zvalidate --fromguid 0 < /tmp/bad-cksum.zfs > /dev/null")
        assert rc == 1, f"expected checksum failure exit 1, got {rc}"
        rc, _ = server.execute(f"zfs send -w {ssnap} | strata-zvalidate --fromguid 0 > /dev/null")
        assert rc == 1, f"expected unauthorized raw stream exit 1, got {rc}"
        rc, _ = server.execute("printf 'not-a-zfs-stream' | strata-zvalidate --fromguid 0 > /tmp/bad.out")
        assert rc == 1, f"expected malformed header exit 1, got {rc}"
        server.succeed("test ! -s /tmp/bad.out")
        rc, _ = server.execute("dd if=/dev/zero bs=312 count=1 status=none | strata-zvalidate --fromguid 0 > /tmp/bad.out")
        assert rc == 1, f"expected malformed 312-byte header exit 1, got {rc}"
        server.succeed("test ! -s /tmp/bad.out")
        server.fail(
            "printf 'not-a-zfs-stream' | strata-zvalidate --fromguid 0 | zfs receive -s -u -o readonly=on tank/strata/client/ds/badrecv@g1"
        )
        server.fail("zfs list tank/strata/client/ds/badrecv")
        server.succeed("rm -f /tmp/good.zfs /tmp/bad-cksum.zfs /tmp/bad.out /tmp/raw-part.zfs")

    with subtest("snapshotPattern mode sends existing snapshots and leaves them"):
        client.succeed("echo x > /rpool/snaps/x", "zfs snapshot rpool/snaps@autosnap_1_hourly", "zfs snapshot rpool/snaps@autosnap_1_daily")
        client.succeed("systemctl start strata-backup@snaps.service")
        client.succeed("systemctl start strata-backup@snaps.service")
        assert len(server.succeed("zfs list -H -t snapshot -o name tank/strata/client/ds/snaps").split()) == 1
        assert client.succeed("zfs get -H -o value userrefs rpool/snaps@autosnap_1_hourly").strip() == "0"
        client.succeed("echo y > /rpool/snaps/y", "zfs snapshot rpool/snaps@autosnap_2_hourly")
        client.succeed("systemctl start strata-backup@snaps.service")
        assert len(server.succeed("zfs list -H -t snapshot -o name tank/strata/client/ds/snaps").split()) == 2
        assert len(client.succeed("zfs list -H -t snapshot -o name rpool/snaps").split()) == 3

    with subtest("list and restore"):
        out = client.succeed("strata sources")
        assert "home" in out and "vol" in out, out
        client.succeed("strata restore home latest --target rpool/restored")
        client.succeed("diff -r /rpool/home /rpool/restored")
        client.succeed("strata restore vol latest --target rpool/vol-restored")
        client.succeed("udevadm settle")
        client.succeed("cmp -n 16777216 /dev/zvol/rpool/vol /dev/zvol/rpool/vol-restored")
        client.succeed("strata restore snaps latest --target rpool/snaps-restored 2>&1 | grep -q incrementally")
        client.succeed("diff -r /rpool/snaps/.zfs/snapshot/autosnap_2_hourly /rpool/snaps-restored")
        client.succeed("zfs destroy -r rpool/snaps-restored")

    with subtest("replace refuses a busy original, preserves delegations, and promotes incremental clones"):
        client.succeed("echo scribble > /rpool/home/b", "zfs set com.example:tag=kept rpool/home")
        client.succeed("systemd-run --unit=holder --working-directory=/rpool/home sleep 600")
        out = client.fail("strata restore home latest --target rpool/home-busy --replace --yes 2>&1")
        assert "nothing was changed" in out, out
        client.fail("zfs list -H -o name | grep -q '^rpool/home-strata-old-'")
        assert client.succeed("zfs get -H -o value mounted rpool/home").strip() == "yes"
        client.succeed("systemctl stop holder", "zfs destroy -r rpool/home-busy")
        client.succeed("strata restore home latest --target rpool/home-new --replace --yes")
        client.succeed("diff -r /rpool/restored /rpool/home")
        old = client.succeed("zfs list -H -o name | grep '^rpool/home-strata-old-'").strip()
        assert client.succeed(f"zfs get -H -o value canmount {old}").strip() == "noauto"
        assert client.succeed("zfs get -H -o value com.example:tag rpool/home").strip() == "kept"
        assert "user strata" in client.succeed("zfs allow rpool/home")
        client.succeed(f"zfs destroy -r {old}")
        # Subsequent unprivileged timer backup succeeds without re-running strata-client-init.
        client.succeed("echo after-replace >> /rpool/home/b", "systemctl start strata-backup@home.service")
        # Incremental local clone replace: promote lets `zfs destroy -r <old>` succeed and preserves `zfs allow`.
        client.succeed(
            "echo z > /rpool/snaps/z",
            "zfs snapshot rpool/snaps@autosnap_3_hourly",
            "systemctl start strata-backup@snaps.service",
        )
        client.succeed("strata restore snaps latest --target rpool/snaps-rep --replace --yes 2>&1 | grep -q incrementally")
        old_snaps = client.succeed("zfs list -H -o name | grep '^rpool/snaps-strata-old-'").strip()
        assert client.succeed("zfs get -H -o value origin rpool/snaps").strip() == "-"
        assert "user strata" in client.succeed("zfs allow rpool/snaps")
        client.succeed(f"zfs destroy -r {old_snaps}")
        client.succeed(
            "echo post-promote > /rpool/snaps/post",
            "zfs snapshot rpool/snaps@autosnap_4_hourly",
            "systemctl start strata-backup@snaps.service",
        )

    with subtest("block file source: mountd dir_fd, ZFS properties, stat skip, incremental resync, full and delta restore"):
        client.succeed("systemctl start strata-backup@vmimg.service")
        vsnaps = server.succeed("zfs list -H -t snapshot -o name -s createtxg tank/strata/client/blk/vmimg").split()
        assert len(vsnaps) == 1 and vsnaps[0].endswith("-g1"), vsnaps
        assert server.succeed("zfs get -Hp -o value recordsize tank/strata/client/blk/vmimg").strip() == "65536"
        assert server.succeed("zfs get -H -o value direct tank/strata/client/blk/vmimg").strip() == "disabled"
        assert server.succeed("zfs get -H -o value compression tank/strata/client/blk/vmimg").strip() == "zstd-3"
        assert server.succeed("zfs get -H -o value checksum tank/strata/client/blk/vmimg").strip() == "blake3"
        assert server.succeed("zfs get -H -o value dedup tank/strata/client/blk/vmimg").strip() == "off"
        assert server.succeed("zfs get -H -o value logbias tank/strata/client/blk/vmimg").strip() == "throughput"
        assert server.succeed("zfs get -H -o value strata:in_progress tank/strata/client/blk/vmimg").strip() == "-"
        assert server.succeed(f"zfs get -H -o value strata:interval {vsnaps[0]}").strip() == "3900"
        for fname in ("data", "hashes", "hashes.l1"):
            st = server.succeed(f"stat -c '%U:%G %a' /var/lib/strata/blk/client/vmimg/{fname}").strip()
            assert st == "strata-zfs:strata-zfs 400", f"{fname}: {st}"
        assert server.succeed("zfs list -H -o name -d 1 tank/strata/_clones").split() == ["tank/strata/_clones"]
        assert client.succeed("zfs list -H -t snapshot -o name rpool/files").strip() == ""
        assert "ZFS snapshot capture of" not in client.succeed("journalctl -u strata-open.service --no-pager")
        # Unchanged file (mtime > 1 tick in the past) skips without creating a new snapshot.
        client.succeed("systemctl start strata-backup@vmimg.service")
        client.succeed("journalctl -u strata-backup@vmimg.service --no-pager | grep -q 'unchanged since gen 1; skipping backup'")
        assert len(server.succeed("zfs list -H -t snapshot -o name tank/strata/client/blk/vmimg").split()) == 1
        # Modify block 1, punch a 1 MiB hole at 4 MiB, and grow to an unaligned 9 MiB + 12345 byte size.
        client.succeed(
            "dd if=/dev/urandom of=/rpool/files/vm.img bs=64K seek=1 count=1 conv=notrunc status=none",
            "fallocate -p -o 4194304 -l 1048576 /rpool/files/vm.img",
            "dd if=/dev/urandom of=/rpool/files/vm.img bs=1M seek=8 count=1 conv=notrunc status=none",
            "dd if=/dev/urandom of=/rpool/files/vm.img bs=12345 count=1 seek=9437184 oflag=seek_bytes conv=notrunc status=none",
        )
        client.succeed("systemctl start strata-backup@vmimg.service")
        vsnaps = server.succeed("zfs list -H -t snapshot -o name -s createtxg tank/strata/client/blk/vmimg").split()
        assert len(vsnaps) == 2 and vsnaps[-1].endswith("-g2"), vsnaps
        b_log = client.succeed("journalctl -u strata-backup@vmimg.service --no-pager")
        assert "18 blocks sent, 16 discarded, 111 unchanged" in b_log, b_log
        for fname in ("data", "hashes", "hashes.l1"):
            assert server.succeed(f"stat -c %a /var/lib/strata/blk/client/vmimg/{fname}").strip() == "400"
        # Full restore and Role::RestoreOnly --delta restore (repairing 2 corrupted blocks).
        client.succeed("strata restore vmimg latest --to /tmp/vmimg-full.img")
        client.succeed("cmp /rpool/files/vm.img /tmp/vmimg-full.img")
        client.succeed(
            "dd if=/dev/urandom of=/tmp/vmimg-full.img bs=64K count=1 conv=notrunc status=none",
            "dd if=/dev/urandom of=/tmp/vmimg-full.img bs=64K seek=16 count=1 conv=notrunc status=none",
        )
        btok = server.succeed("strata-server restore-token client --ttl 10m").strip()
        delta_out = client.succeed(f"strata --restore-token '{btok}' restore vmimg latest --to /tmp/vmimg-full.img --delta 2>&1")
        assert "2 written, 0 discarded, 143 unchanged" in delta_out, delta_out
        client.succeed("cmp /rpool/files/vm.img /tmp/vmimg-full.img")
        rep_err = client.fail(f"strata --restore-token '{btok}' restore vmimg latest --replace --yes 2>&1")
        assert "ReadWrite" in rep_err or "Forbidden" in rep_err, rep_err
        server.succeed("strata-server restore-token revoke client")
        assert server.succeed("zfs list -H -o name -d 1 tank/strata/_clones").split() == ["tank/strata/_clones"]
        client.succeed("rm -f /tmp/vmimg-full.img")

    with subtest("raw block devices via strata-open: ext4 FIFREEZE, vfat syncfs live read, and blockSources override"):
        client.succeed("systemctl start strata-backup@rawdev.service")
        open_log = client.succeed("journalctl -u strata-open.service --no-pager")
        assert "crash-consistent only" not in open_log, open_log
        assert server.succeed("zfs get -Hp -o value recordsize tank/strata/client/blk/rawdev").strip() == "131072"
        assert server.succeed("zfs get -H -o value direct tank/strata/client/blk/rawdev").strip() == "disabled"
        client.succeed("strata restore rawdev latest --to /tmp/rawdev-restored.img")
        client.succeed(
            "mount -o loop,ro,noload /tmp/rawdev-restored.img /mnt/ext4-check",
            "cmp /mnt/ext4-test/blob /mnt/ext4-check/blob",
            "cmp /mnt/ext4-test/data.txt /mnt/ext4-check/data.txt",
            "umount /mnt/ext4-check",
        )
        rc, fsck_out = client.execute("e2fsck -p /tmp/rawdev-restored.img 2>&1")
        assert rc in (0, 1), f"e2fsck -p rc={rc}: {fsck_out}"
        client.succeed("e2fsck -fn /tmp/rawdev-restored.img")
        # Confirm ext4 mountpoint thawed and backup #2 captures post-mutation writes without stale bdev cache.
        client.succeed(
            "echo thawed > /mnt/ext4-test/thaw.txt",
            "echo updated-ext4-v2 > /mnt/ext4-test/data.txt",
            "dd if=/dev/urandom of=/mnt/ext4-test/blob2 bs=1M count=1 status=none",
            "systemctl start strata-backup@rawdev.service",
            "strata restore rawdev latest --to /tmp/rawdev-restored-v2.img",
            "mount -o loop,ro,noload /tmp/rawdev-restored-v2.img /mnt/ext4-check",
            "cmp /mnt/ext4-test/thaw.txt /mnt/ext4-check/thaw.txt",
            "cmp /mnt/ext4-test/data.txt /mnt/ext4-check/data.txt",
            "cmp /mnt/ext4-test/blob /mnt/ext4-check/blob",
            "cmp /mnt/ext4-test/blob2 /mnt/ext4-check/blob2",
            "umount /mnt/ext4-check",
        )
        rc, fsck_out = client.execute("e2fsck -p /tmp/rawdev-restored-v2.img 2>&1")
        assert rc in (0, 1), f"e2fsck -p v2 rc={rc}: {fsck_out}"
        client.succeed("e2fsck -fn /tmp/rawdev-restored-v2.img")
        # vfat ESP exercises Tier 4 syncfs + BLKFLSBUF + live raw read across backup #1 and post-mutation backup #2.
        client.succeed("systemctl start strata-backup@espdev.service")
        open_log = client.succeed("journalctl -u strata-open.service --no-pager")
        assert "/dev/loop1" in open_log and "crash-consistent only" in open_log, open_log
        client.succeed(
            "strata restore espdev latest --to /tmp/espdev-restored.img",
            "mount -o loop,ro /tmp/espdev-restored.img /mnt/esp-check",
            "cmp /mnt/esp-test/boot.efi /mnt/esp-check/boot.efi",
            "umount /mnt/esp-check",
            "dd if=/dev/urandom of=/mnt/esp-test/boot.efi bs=1M count=1 status=none",
            "echo esp-v2 > /mnt/esp-test/v2.txt",
            "systemctl start strata-backup@espdev.service",
            "strata restore espdev latest --to /tmp/espdev-restored-v2.img",
            "mount -o loop,ro /tmp/espdev-restored-v2.img /mnt/esp-check",
            "cmp /mnt/esp-test/boot.efi /mnt/esp-check/boot.efi",
            "cmp /mnt/esp-test/v2.txt /mnt/esp-check/v2.txt",
            "umount /mnt/esp-check",
            "rm -f /tmp/rawdev-restored.img /tmp/rawdev-restored-v2.img /tmp/espdev-restored.img /tmp/espdev-restored-v2.img",
        )
        assert server.succeed("zfs list -H -o name -d 1 tank/strata/_clones").split() == ["tank/strata/_clones"]

    with subtest("block --replace and independent-sibling block rebase"):
        vnames = client.succeed("strata snapshots vmimg | awk 'NR > 1 {print $1}'").split()
        g1 = vnames[0]
        client.succeed(f"strata restore vmimg {g1} --to /tmp/vmimg-g1.img")
        client.succeed(f"strata restore vmimg {g1} --replace --yes")
        client.succeed("cmp /rpool/files/vm.img /tmp/vmimg-g1.img")
        assert server.succeed("zfs get -H -o value strata:rebase:vmimg tank/strata/client/blk").strip() != "-"
        client.succeed(
            "dd if=/dev/urandom of=/rpool/files/vm.img bs=64K count=1 conv=notrunc status=none",
            "systemctl start strata-backup@vmimg.service",
        )
        vhead = client.succeed("strata snapshots vmimg | awk 'END {print $1}'").strip()
        vsib = "tank/strata/client/blk/vmimg.g" + vhead.rsplit("-g", 1)[1]
        assert vsib.endswith(".g3"), vsib
        assert server.succeed(f"zfs get -H -o value origin {vsib}").strip() == "-"
        assert server.succeed("zfs get -H -o value origin tank/strata/client/blk/vmimg").strip() == "-"
        assert server.succeed("zfs get -H -o value strata:rebase:vmimg tank/strata/client/blk").strip() == "-"
        assert server.succeed("zfs list -H -o name -d 1 tank/strata/_clones").split() == ["tank/strata/_clones"]
        client.succeed("strata restore vmimg latest --to /tmp/vmimg-g3.img", "cmp /rpool/files/vm.img /tmp/vmimg-g3.img")
        for _ in range(3):
            client.succeed(
                "dd if=/dev/urandom of=/rpool/files/vm.img bs=64K count=1 conv=notrunc status=none",
                "systemctl start strata-backup@vmimg.service",
            )
        server.fail("zfs list tank/strata/client/blk/vmimg")
        out = client.succeed("strata sources")
        assert out.count("vmimg") == 1, out
        client.succeed("rm -f /tmp/vmimg-g1.img /tmp/vmimg-g3.img")

    with subtest("server status and hardened non-root stale check"):
        out = server.succeed("strata-server status")
        for src in ("home", "vmimg", "rawdev", "espdev"):
            assert src in out, out
        assert "ok" in out, out
        server.succeed("systemctl start strata-stale.service")
        assert server.succeed("systemctl show -p User --value strata-stale.service").strip() == "strata-zfs"
        prom = server.succeed("cat /var/lib/strata-metrics/strata.prom")
        assert 'strata_source_stale{client="client",source="home"} 0' in prom, prom
        assert 'strata_source_stale{client="client",source="vmimg"} 0' in prom, prom
        assert server.succeed("stat -c %a /var/lib/strata-metrics/strata.prom").strip() == "644"

    with subtest("rebase onto an older snapshot, then the abandoned branch goes"):
        names = client.succeed("strata snapshots home | awk 'NR > 1 {print $1}'").split()
        s = names[-2]
        client.succeed(f"strata restore home {s} --target rpool/home-rb --replace --yes")
        assert server.succeed("zfs get -H -o value strata:rebase:home tank/strata/client/ds").strip() != "-"
        client.succeed("echo rebased > /rpool/home/c", "systemctl start strata-backup@home.service")
        head = client.succeed("strata snapshots home | awk 'END {print $1}'").strip()
        sib = "tank/strata/client/ds/home.g" + head.rsplit("-g", 1)[1]
        assert server.succeed(f"zfs get -H -o value origin {sib}").strip() == "-"
        assert server.succeed("zfs get -H -o value origin tank/strata/client/ds/home").strip() == "-"
        assert server.succeed("zfs get -H -o value strata:rebase:home tank/strata/client/ds").strip() == "-"
        client.succeed("strata restore home latest --target rpool/home-check", "diff -r /rpool/home /rpool/home-check")
        for i in range(3):
            client.succeed(f"echo {i} >> /rpool/home/c", "systemctl start strata-backup@home.service")
        server.fail("zfs list tank/strata/client/ds/home")
        out = client.succeed("strata sources")
        assert out.count("home") == 1, out

    with subtest("privilege split"):
        assert server.succeed("systemctl show -p User --value strata-zfsd").strip() == "strata-zfs"
        assert server.succeed("systemctl show -p DynamicUser --value strata-netd.service").strip() == "yes"
        rwp = server.succeed("systemctl show -p ReadWritePaths --value strata-zfsd.service").strip()
        assert "/var/lib/strata/blk" not in rwp and "/var/lib/strata/server" in rwp, rwp
        assert server.succeed("systemctl show -p PrivateNetwork --value strata-mountd.service").strip() == "yes"
        assert server.succeed("systemctl show -p RuntimeDirectoryPreserve --value strata-mountd.service").strip() == "yes"
        assert client.succeed("systemctl show -p User --value strata-backup@home").strip() == "strata"
        assert client.succeed("systemctl show -p StateDirectory --value strata-backup@vmimg").strip() == "strata-client"
        assert client.succeed("systemctl show -p PrivateNetwork --value strata-open.service").strip() == "yes"
        assert client.succeed("systemctl show -p RuntimeDirectory --value strata-open.service").strip() == "strata-open"
        assert client.succeed("systemctl show -p RuntimeDirectoryPreserve --value strata-open.service").strip() == "yes"
        assert client.succeed("stat -c '%U:%G %a' /run/strata-open").strip() == "root:root 700"
        assert client.succeed("systemctl show -p LoadCredential --value strata-client-net@0.service").strip() == ""

    with subtest("wrong key and wrong server pin fail without lockout, rotation works, RestoreOnly enforced"):
        client.succeed("strata-server keygen --out /tmp/bad.key")
        out = client.fail("strata --key-file /tmp/bad.key sources 2>&1")
        assert "AuthFailed" in out, out
        client.succeed("jq --arg k '${clientPub2}' '.serverPublicKey = $k' /etc/strata/client.json > /tmp/bad-pin.json")
        out = client.fail("strata --config /tmp/bad-pin.json sources 2>&1")
        assert "UnknownIssuer" in out or "InvalidCertificate" in out, out
        # No per-client lockout: legitimate key and rotated key2 succeed immediately.
        client.succeed("strata sources")
        client.succeed("strata --key-file /etc/strata-client2.key sources")
        # Offline recoveryPublicKeys: list + restore succeed, backup is Forbidden.
        client.succeed("strata --key-file /etc/strata-recovery.key sources")
        client.succeed("strata --key-file /etc/strata-recovery.key restore home latest --target rpool/rec-offline")
        out = client.fail("strata --key-file /etc/strata-recovery.key backup home --spawn-net 2>&1")
        assert "Forbidden" in out, out
        # Ephemeral restore-token: list + restore succeed, backup Forbidden, revoke invalidates immediately.
        tok = server.succeed("strata-server restore-token client --ttl 10m").strip()
        client.succeed(f"strata --restore-token '{tok}' sources")
        client.succeed(f"strata --restore-token '{tok}' restore home latest --target rpool/rec-tok")
        out = client.fail(f"strata --restore-token '{tok}' backup home --spawn-net 2>&1")
        assert "Forbidden" in out, out
        server.succeed("strata-server restore-token revoke client")
        out = client.fail(f"strata --restore-token '{tok}' sources 2>&1")
        assert "AuthFailed" in out, out
  '';
}
