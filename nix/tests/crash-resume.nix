# Power cuts on real ZFS: the server crashes in the middle of a full dataset backup, the
# client crashes in the middle of the resumed dataset backup, and the client crashes mid-transfer
# after checkpointing a block file backup (verifying `strata:in_progress`, unconditional
# `hashes.l1` rebuild from `hashes` against a reverted block, checkpoint reuse, and byte-exact restore).
self:
{ lib, ... }:
let
  # Test-only Ed25519 keypairs for the NixOS KVM VM test.
  serverPriv = "ed25519-priv:38722772d13334c0161c211d1716b07f8629c1c24d10b5e02b2668a75fb54b63";
  serverPub = "ed25519:eaf45236c9cda0a5f189980351a8a5d4055dd36e02e88f9084f5a33724fe157a";
  clientPriv = "ed25519-priv:0a5a13da17f6a431a26f334606ad9da8f8feed62eac9d28dde2dace0865c2a13";
  clientPub = "ed25519:f6962a47ca48fa841d1bdcda057c7d2fb26e18c08e4a9662ea4bd2c60e85e5d6";

  zfsNode =
    { pkgs, ... }:
    {
      virtualisation.emptyDiskImages = [ 1536 ];
      virtualisation.memorySize = 2048;
      boot.supportedFilesystems = [ "zfs" ];
      boot.zfs.devNodes = "/dev/disk/by-uuid";
      boot.zfs.forceImportRoot = false;
      environment.systemPackages = [
        pkgs.diffutils
        pkgs.iproute2
      ];
    };
in
{
  name = "strata-crash-resume";

  nodes = {
    server =
      { ... }:
      {
        imports = [
          self.nixosModules.server
          zfsNode
        ];
        networking.hostId = "5e1f0011";
        services.strata.server = {
          enable = true;
          pool = "tank";
          openFirewall = true;
          serverKeyFile = "/var/lib/strata-test/server.key";
          clients.client.publicKeys = [ clientPub ];
        };
      };
    client =
      { ... }:
      {
        imports = [
          self.nixosModules.client
          zfsNode
        ];
        networking.hostId = "5e1f0012";
        boot.kernelModules = [ "sch_tbf" ];
        environment.etc."strata-client.key" = {
          text = "${clientPriv}\n";
          mode = "0400";
        };
        services.strata.client = {
          enable = true;
          server = "server:7420";
          serverPublicKey = serverPub;
          name = "client";
          keyFile = "/etc/strata-client.key";
          sources = {
            big.dataset = "rpool/big";
            blkbig.file = "/rpool/blkbig/vm.img";
          };
        };
      };
  };

  testScript = ''
    import datetime as dt
    import re

    MIB = 1024 * 1024

    def receive_token():
        return server.succeed(
            "zfs get -H -o value receive_resume_token tank/strata/client/ds/big 2>/dev/null || echo -"
        ).strip()

    def received_bytes():
        rc, out = server.execute("zfs get -Hp -o value used tank/strata/client/ds/big 2>/dev/null")
        val = out.strip()
        return int(val) if rc == 0 and val.isdigit() else 0

    def block_in_progress():
        return server.succeed(
            "zfs get -H -o value strata:in_progress tank/strata/client/blk/blkbig 2>/dev/null || echo -"
        ).strip()

    def block_used_bytes():
        rc, out = server.execute("zfs get -Hp -o value used tank/strata/client/blk/blkbig 2>/dev/null")
        val = out.strip()
        return int(val) if rc == 0 and val.isdigit() else 0

    def block_checkpointed_and_streaming():
        if block_in_progress() == "-":
            return False
        # Verify checkpoint 1 (at 256 MiB) persisted non-zero group-0 hash in hashes.l1[64..80].
        rc, l1_hex = server.execute(
            "od -An -tx1 -j 64 -N 16 /var/lib/strata/blk/client/blkbig/hashes.l1 2>/dev/null"
        )
        if rc != 0 or not any(tok != "00" for tok in l1_hex.split()):
            return False
        return block_used_bytes() >= 12 * MIB

    start_all()
    server.wait_for_unit("multi-user.target")
    client.wait_for_unit("multi-user.target")
    server.succeed("systemctl stop strata-stale.timer strata-scrub-report.timer")
    client.succeed("systemctl stop 'strata-backup@*.timer'")

    server.succeed(
        "zpool create tank /dev/vdb",
        "install -d -m 0755 /var/lib/strata-test",
        "printf '%s\n' '${serverPriv}' > /var/lib/strata-test/server.key",
        "chown strata-zfs:strata-zfs /var/lib/strata-test/server.key",
        "chmod 0600 /var/lib/strata-test/server.key",
        "systemctl restart strata-init",
        "sync",
    )

    client.succeed(
        "zpool create rpool /dev/vdb",
        "zfs create -o compression=off rpool/big",
        "for i in 1 2 3 4; do dd if=/dev/urandom of=/rpool/big/f$i bs=1M count=40 status=none; done",
        "systemctl restart strata-client-init",
        "tc qdisc replace dev eth1 root tbf rate 40mbit burst 256k latency 50ms",
        "sync",
    )

    with subtest("server power cut mid-stream leaves resumable state"):
        client.succeed("systemctl start --no-block strata-backup@big.service")
        retry(lambda _: received_bytes() >= 20 * MIB, timeout=dt.timedelta(seconds=120))
        server.crash()
        server.start()
        server.wait_for_unit("multi-user.target")
        server.succeed(
            "systemctl stop strata-stale.timer strata-scrub-report.timer",
            "udevadm settle",
            "zpool import -d /dev/disk/by-uuid tank",
            "systemctl restart strata-init",
        )
        tok1 = receive_token()
        assert tok1 != "-", "no resume token after the server crash"
        used1 = received_bytes()
        assert 0 < used1 < 140 * MIB, f"unexpected received bytes after server crash: {used1}"
        # Type=oneshot exits 3 from `is-active` while still `activating`; wait for terminal state.
        retry(
            lambda _: client.succeed(
                "systemctl show -p ActiveState --value strata-backup@big.service"
            ).strip()
            in ("failed", "inactive"),
            timeout=dt.timedelta(seconds=180),
        )

    with subtest("client power cut during the resumed run advances the resume token"):
        client.succeed("systemctl start --no-block strata-backup@big.service")
        client.wait_until_succeeds(
            "journalctl -u strata-backup@big.service | grep -q resuming",
            timeout=dt.timedelta(seconds=120),
        )
        retry(lambda _: received_bytes() >= used1 + 20 * MIB, timeout=dt.timedelta(seconds=120))
        client.crash()
        client.start()
        client.wait_for_unit("multi-user.target")
        client.succeed(
            "systemctl stop 'strata-backup@*.timer'",
            "udevadm settle",
            "zpool import -d /dev/disk/by-uuid rpool",
            "systemctl restart strata-client-init",
        )
        server.wait_until_succeeds(
            "journalctl -b -u strata-zfsd.service | grep -q 'resume state preserved'",
            timeout=dt.timedelta(seconds=240),
        )
        tok2 = receive_token()
        assert tok2 != "-" and tok2 != tok1, f"resume token did not advance: {tok1!r} -> {tok2!r}"

    with subtest("next run resumes and completes"):
        client.succeed("systemctl start strata-backup@big.service")
        client.succeed("journalctl -b -u strata-backup@big.service | grep -q resuming")
        assert receive_token() == "-"
        assert client.succeed("zfs list -H -t snapshot -o name rpool/big").strip() == ""
        assert len(client.succeed("zfs list -H -t bookmark -o name rpool/big").split()) == 1

    with subtest("restored data matches"):
        client.succeed("strata restore big latest --target rpool/big-restored")
        client.succeed("diff -r /rpool/big /rpool/big-restored")

    with subtest("block backup client power cut after checkpoint leaves strata:in_progress"):
        # 260 MiB compressible non-zero prefix crosses the 256 MiB checkpoint quickly over the
        # 40 mbit link; the 100 MiB random tail stretches ~21 s so we crash deterministically
        # after checkpoint 1 is synced on disk and well before commit.
        client.succeed(
            "zfs create -o compression=lz4 rpool/blkbig",
            "dd if=/dev/zero bs=1M count=260 status=none | tr '\\0' 'A' > /rpool/blkbig/vm.img",
            "dd if=/dev/urandom of=/rpool/blkbig/vm.img bs=1M seek=260 count=100 conv=notrunc status=none",
            "tc qdisc replace dev eth1 root tbf rate 40mbit burst 256k latency 50ms",
            "sync",
        )
        client.succeed("systemctl start --no-block strata-backup@blkbig.service")
        retry(lambda _: block_checkpointed_and_streaming(), timeout=dt.timedelta(seconds=120))
        mid_used = block_used_bytes()
        assert mid_used < 95 * MIB, f"expected mid-transfer used bytes below tail size, got {mid_used}"
        client.crash()
        client.start()
        client.wait_for_unit("multi-user.target")
        client.succeed(
            "systemctl stop 'strata-backup@*.timer'",
            "udevadm settle",
            "zpool import -d /dev/disk/by-uuid rpool",
            "systemctl restart strata-client-init",
        )
        server.wait_until_succeeds(
            "journalctl -b -u strata-zfsd.service | grep -q 'strata:in_progress preserved'",
            timeout=dt.timedelta(seconds=240),
        )
        assert block_in_progress() == "1", f"expected strata:in_progress=1, got {block_in_progress()!r}"
        mid_snaps = server.succeed("zfs list -H -t snapshot -o name tank/strata/client/blk/blkbig").split()
        assert mid_snaps == ["tank/strata/client/blk/blkbig@ckpt-1"], mid_snaps

    with subtest("block resume rebuilds stale hashes.l1, repairs reverted blocks, and commits intact"):
        # 1) Zero group 0 in working hashes.l1, sync, and snapshot @ckpt-2 so stale L1 survives
        #    lzc_rollback (independently falsifying rebuild_l1_from_l0() and exercising
        #    destroy_ckpt_snapshots(..., keep_newest=true) pruning @ckpt-1).
        # 2) Corrupt block 32 (2 MiB, group 2 — untouched on client) in working data after @ckpt-2
        #    so group 2 is skipped on resume and only lzc_rollback restores its 'A' bytes.
        server.succeed(
            "dd if=/dev/zero of=/var/lib/strata/blk/client/blkbig/hashes.l1 bs=1 seek=64 count=16 conv=notrunc status=none",
            "sync",
            "zfs snapshot tank/strata/client/blk/blkbig@ckpt-2",
            "dd if=/dev/urandom of=/var/lib/strata/blk/client/blkbig/data bs=64K seek=32 count=1 conv=notrunc status=none",
            "sync",
        )
        client.succeed(
            "dd if=/dev/zero of=/rpool/blkbig/vm.img bs=64K count=16 conv=notrunc status=none",
            "dd if=/dev/urandom of=/rpool/blkbig/vm.img bs=64K seek=16 count=1 conv=notrunc status=none",
            "sync",
        )
        client.succeed("systemctl start strata-backup@blkbig.service")
        assert block_in_progress() == "-", f"expected strata:in_progress cleared, got {block_in_progress()!r}"
        bsnaps = server.succeed("zfs list -H -t snapshot -o name tank/strata/client/blk/blkbig").split()
        assert len(bsnaps) == 1 and bsnaps[0].endswith("-g1"), bsnaps
        jlog = client.succeed("journalctl -b -u strata-backup@blkbig.service --no-pager")
        m = re.search(r"blkbig: committed \S+ \((\d+) blocks sent, (\d+) discarded, (\d+) unchanged\)", jlog)
        assert m is not None, jlog
        sent, discarded, unchanged = map(int, m.groups())
        assert discarded == 16 and unchanged >= 4000 and sent >= 1600, (sent, discarded, unchanged)
        for fname in ("data", "hashes", "hashes.l1"):
            assert server.succeed(f"stat -c %a /var/lib/strata/blk/client/blkbig/{fname}").strip() == "400"
        client.succeed("strata restore blkbig latest --to /rpool/blkbig-restored.img")
        client.succeed("cmp /rpool/blkbig/vm.img /rpool/blkbig-restored.img")
  '';
}
