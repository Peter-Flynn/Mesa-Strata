# Real ZFS end to end: Option C TLS 1.3 Server-RPK + Ed25519 auth, dataset/zvol/file/device
# backups, strata-mountd dir_fd + strata-open tiered capture, incrementals, holds, retention,
# server isolation properties, raw encrypted full/incremental/resumed sends, strata-zvalidate
# stream rejection, listing, full + delta restore, incremental clone replace with promote +
# delegation preservation, independent-sibling dataset & block rebase, non-root stale check,
# key rotation, wrong key / wrong server pin rejection without lockout, Role::RestoreOnly,
# and encrypted server <pool>/strata (non-raw vs raw encryptionroot backup and restore).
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
      { pkgs, ... }:
      let
        diskPushPy = pkgs.python3.withPackages (p: [
          p.cryptography
          p.xxhash
        ]);
      in
      {
        imports = [
          self.nixosModules.server
          zfsNode
        ];
        networking.hostId = "5e1f0001";
        systemd.tmpfiles.rules = [ "d /var/lib/strata-metrics 0755 strata-zfs strata-zfs -" ];
        environment.etc."strata-disk-push.py" = {
          mode = "0755";
          text = ''
            #!${diskPushPy}/bin/python3
            import array, json, os, socket, struct, sys, time
            import xxhash
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

            LOCAL_MSG = 2048
            NAME_MAX = 64
            SNAP_MAX = 255
            LAYOUT_CHUNK = 1920
            BS = 65536
            MIB = 1024 * 1024
            HASH_ZERO = b"\x00" * 16
            HASH_COLLISION = b"\x01" + b"\x00" * 15
            assert xxhash.xxh3_128_intdigest(b"") == 0x99AA06D3014798D86001C324468D497F

            def enc_str(s, max_len):
                b = s.encode("utf-8")
                assert len(b) <= max_len
                return struct.pack("<H", len(b)) + b + b"\x00" * (max_len - len(b))

            def enc_bytes(b, max_len):
                assert len(b) <= max_len
                return struct.pack("<H", len(b)) + b + b"\x00" * (max_len - len(b))

            def frame(tag, body=b""):
                raw = struct.pack("<H", tag) + body
                assert len(raw) <= LOCAL_MSG
                return raw + b"\x00" * (LOCAL_MSG - len(raw))

            def call(sock, req, expect_fd=False):
                sock.sendall(req)
                if expect_fd:
                    fds = array.array("i")
                    data, anc, _, _ = sock.recvmsg(LOCAL_MSG, socket.CMSG_SPACE(fds.itemsize * 2))
                    for lvl, ty, cdata in anc:
                        if lvl == socket.SOL_SOCKET and ty == socket.SCM_RIGHTS:
                            fds.frombytes(cdata[: len(cdata) - (len(cdata) % fds.itemsize)])
                else:
                    data = sock.recv(LOCAL_MSG)
                    fds = array.array("i")
                assert len(data) == LOCAL_MSG, f"short zfsd reply: {len(data)}"
                tag = struct.unpack_from("<H", data, 0)[0]
                if tag == 15:
                    code = data[2]
                    mlen = struct.unpack_from("<H", data, 3)[0]
                    msg = data[5 : 5 + mlen].decode("utf-8", "replace")
                    raise RuntimeError(f"zfsd error {code}: {msg}")
                return tag, data, list(fds)

            # Tag 11 is ZResp::Busy (e.g. PendingDiskRebase::materialize detached past REBASE_SYNC_WAIT = 2s
            # or another RPC still holds the source slot).
            def call_retry_busy(sock, req, retries=60, delay_s=1.0):
                for _ in range(retries):
                    tag, data, fds = call(sock, req)
                    if tag != 11:
                        return tag, data, fds
                    time.sleep(delay_s)
                return call(sock, req)

            def canon_hash(chunk):
                if not any(chunk):
                    return HASH_ZERO
                h = xxhash.xxh3_128_intdigest(chunk).to_bytes(16, "little")
                return HASH_COLLISION if h == HASH_ZERO else h

            def make_part(size_bytes, seed):
                out = bytearray(size_bytes)
                for b in range(size_bytes // BS):
                    if b == 3:
                        continue
                    fill = (seed + b * 17) & 0xFF
                    if fill == 0:
                        fill = 1
                    out[b * BS : (b + 1) * BS] = bytes([fill]) * BS
                return bytes(out)

            def connect_authed(priv_hex):
                key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
                pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                sock.connect("/run/strata/zfsd.sock")
                tag, data, _ = call(sock, frame(1))
                assert tag == 2
                srv_pk = data[2:34]
                tag, data, _ = call(sock, frame(3))
                assert tag == 4
                nonce = data[2:34]
                ekm = b"\x00" * 32
                sig = key.sign(b"strata-client-auth-v1\x00" + srv_pk + ekm + nonce)
                req = frame(4, struct.pack("<H", 1) + enc_str("client", NAME_MAX) + ekm + pub + sig)
                tag, data, _ = call(sock, req)
                assert tag == 5 and data[4] == 0, f"auth failed: tag={tag}"
                return sock

            def write_all(fd, buf):
                mv = memoryview(buf)
                while mv:
                    n = os.write(fd, mv)
                    mv = mv[n:]

            def push_disk(source, s1, s2, out_dir=None):
                p1 = make_part(MIB, s1)
                p2 = make_part(2 * MIB, s2)
                if out_dir:
                    os.makedirs(out_dir, exist_ok=True)
                    with open(os.path.join(out_dir, "p1_esp.bin"), "wb") as f:
                        f.write(p1)
                    with open(os.path.join(out_dir, "p2_os.bin"), "wb") as f:
                        f.write(p2)
                layout = json.dumps({
                    "version": 1,
                    "style": "gpt",
                    "diskSizeBytes": 8 * MIB,
                    "logicalSectorSize": 512,
                    "physicalSectorSize": 4096,
                    "diskGuid": "11111111-2222-4333-8444-555555555555",
                    "wasDynamicSystemDisk": False,
                    "partitions": [
                        {
                            "partName": "p1_esp",
                            "partitionNumber": 1,
                            "role": "esp",
                            "startOffset": MIB,
                            "lengthBytes": len(p1),
                            "filesystem": "FAT32",
                            "gptTypeGuid": "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
                            "gptPartGuid": "aaaaaaaa-1111-4111-8111-111111111111",
                            "gptAttributes": 0,
                            "gptName": "EFI",
                        },
                        {
                            "partName": "p2_os",
                            "partitionNumber": 2,
                            "role": "windowsOs",
                            "startOffset": 2 * MIB,
                            "lengthBytes": len(p2),
                            "filesystem": "NTFS",
                            "gptTypeGuid": "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7",
                            "gptPartGuid": "bbbbbbbb-2222-4222-8222-222222222222",
                            "gptAttributes": 0,
                            "gptName": "Windows",
                        },
                    ],
                }).encode("utf-8")
                sock = connect_authed("${lib.removePrefix "ed25519-priv:" clientPriv1}")
                try:
                    body = enc_str(source, NAME_MAX) + bytes([3, 0, 0]) + struct.pack("<QI", 0, 0) + bytes([0]) + struct.pack("<Q", 0)
                    tag, data, _ = call_retry_busy(sock, frame(7, body))
                    assert tag == 10, f"expected Ready, got {tag}"
                    srv_gen = struct.unpack_from("<Q", data, 2)[0]
                    tag, _, _ = call(sock, frame(22, enc_bytes(layout, LAYOUT_CHUNK) + bytes([1])))
                    assert tag == 1
                    for part_name, blob in (("p1_esp", p1), ("p2_os", p2)):
                        tag, _, _ = call(sock, frame(23, enc_str(part_name, NAME_MAX) + struct.pack("<QI", len(blob), BS)))
                        assert tag == 21
                        tag, _, fds = call(sock, frame(17), expect_fd=True)
                        assert tag == 16 and len(fds) == 1
                        fd = fds[0]
                        try:
                            for idx in range(len(blob) // BS):
                                off = idx * BS
                                chunk = blob[off : off + BS]
                                h = canon_hash(chunk)
                                if h == HASH_ZERO:
                                    write_all(fd, struct.pack("<IBQQ", 17, 2, off, BS))
                                else:
                                    flen = 1 + 14 + 16 + BS
                                    write_all(fd, struct.pack("<IBQHI", flen, 1, off, 1, BS) + h + chunk)
                            write_all(fd, struct.pack("<IB", 1, 4))
                        finally:
                            os.close(fd)
                    tag, data, _ = call(sock, frame(10, struct.pack("<QBQ", srv_gen + 1, 1, 3600)))
                    assert tag == 13
                    slen = struct.unpack_from("<H", data, 2)[0]
                    print(data[4 : 4 + slen].decode("utf-8"))
                finally:
                    sock.close()

            def rebase_disk(source, snapshot):
                sock = connect_authed("${lib.removePrefix "ed25519-priv:" clientPriv1}")
                try:
                    tag, _, _ = call_retry_busy(sock, frame(14, enc_str(source, NAME_MAX) + enc_str(snapshot, SNAP_MAX)))
                    assert tag == 1, f"expected Ok, got {tag}"
                finally:
                    sock.close()

            def mountd_call(tag, body, expect_fd=False):
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                sock.connect("/run/strata/mountd.sock")
                try:
                    rtag, data, fds = call(sock, frame(tag, body), expect_fd=expect_fd)
                    for fd in fds:
                        os.close(fd)
                    if rtag != 1:
                        mlen = struct.unpack_from("<H", data, 2)[0]
                        msg = data[4 : 4 + mlen].decode("utf-8", "replace")
                        raise RuntimeError(f"mountd error: {msg}")
                    if expect_fd:
                        assert len(fds) == 1, f"expected 1 fd from mountd, got {len(fds)}"
                finally:
                    sock.close()

            if sys.argv[1] == "push":
                push_disk(sys.argv[2], int(sys.argv[3], 0), int(sys.argv[4], 0), sys.argv[5] if len(sys.argv) > 5 else None)
            elif sys.argv[1] == "rebase":
                rebase_disk(sys.argv[2], sys.argv[3])
            elif sys.argv[1] == "mount-open":
                mountd_call(1, enc_str(sys.argv[2], SNAP_MAX) + bytes([1 if sys.argv[3] == "ro" else 0]), expect_fd=True)
            elif sys.argv[1] == "unmount":
                mountd_call(2, enc_str(sys.argv[2], SNAP_MAX), expect_fd=False)
            else:
                raise SystemExit(f"unknown cmd {sys.argv[1]}")
          '';
        };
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
          scrubReport.textfile = "/var/lib/strata-metrics/strata-scrub.prom";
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
          pkgs.attr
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
    import datetime as dt
    import json
    import os
    import tempfile

    start_all()
    for m in (server, client):
        m.wait_for_unit("multi-user.target")
    server.succeed("systemctl stop strata-stale.timer strata-scrub-report.timer")
    client.succeed("systemctl stop 'strata-backup@*.timer'")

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
        assert server.succeed("zfs get -H -o value mountpoint tank/strata").strip() == "none"
        assert server.succeed("zfs get -H -o value checksum tank/strata").strip() == "blake3"
        assert server.succeed("zfs get -H -o value mountpoint tank/strata/_server").strip() == "/var/lib/strata/server"
        assert server.succeed("zfs get -H -o value canmount tank/strata/_clones").strip() == "off"
        assert server.succeed("zfs get -H -o value mountpoint tank/strata/_clones").strip() == "legacy"
        assert server.succeed("zfs get -H -o value mountpoint tank/strata/client/ds").strip() == "none"
        assert server.succeed("zfs get -H -o value canmount tank/strata/client/blk").strip() == "off"
        assert server.succeed("zfs get -H -o value mountpoint tank/strata/client/blk").strip() == "legacy"
        assert server.succeed("zfs get -H -o value logbias tank/strata/client/ds").strip() == "latency"
        assert server.succeed("zfs get -H -o value logbias tank/strata/client/blk").strip() == "throughput"
        assert server.succeed("cat /var/lib/strata/server/server.pub").strip() == "${serverPub}"
        assert server.succeed("strata-server pubkey --server").strip() == "${serverPub}"

        def zfs_user_perms(ds):
            out = server.succeed(f"zfs allow {ds}")
            found = set()
            for line in out.splitlines():
                parts = line.split()
                if len(parts) == 3 and parts[0] == "user" and parts[1] == "strata-zfs":
                    found.update(parts[2].split(","))
            return found

        for zero_ds in ("tank/strata", "tank/strata/_server", "tank/strata/client"):
            raw = server.succeed(f"zfs allow {zero_ds}").strip()
            assert raw == "", f"expected zero delegations on {zero_ds}, got:\n{raw}"

        assert zfs_user_perms("tank/strata/_clones") == {"create", "destroy", "mount"}
        assert zfs_user_perms("tank/strata/client/ds") == {
            "create",
            "destroy",
            "mount",
            "receive",
            "send",
            "snapshot",
            "hold",
            "release",
            "userprop",
            "readonly",
            "compression",
            "checksum",
        }
        assert zfs_user_perms("tank/strata/client/blk") == {
            "create",
            "destroy",
            "mount",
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
        }

    client.succeed(
        "zpool create rpool /dev/vdb",
        "zfs create -o xattr=sa rpool/home",
        "zfs create rpool/snaps",
        "zfs create rpool/files",
        "zfs create -V 64M rpool/vol",
        "echo strata-test-passphrase | zfs create -o encryption=on -o keyformat=passphrase -o keylocation=prompt -o xattr=sa -o compression=lz4 rpool/secret",
        "echo classified > /rpool/secret/f",
        "dd if=/dev/urandom of=/rpool/secret/trunc bs=1M count=1 status=none",
        # 5000 B compressible xattr forces a 5120 B SA spill block so LZ4 compresses psize < lsize on both ashift=9 and ashift=12.
        'setfattr -n user.strata_spill -v "$(printf "%*s" 5000 "" | tr " " a)" /rpool/secret/f',
        "udevadm settle",
        "dd if=/dev/urandom of=/rpool/home/a bs=1M count=20",
        "echo hello > /rpool/home/b",
        "dd if=/dev/urandom of=/rpool/home/trunc bs=1M count=1 status=none",
        'setfattr -n user.strata_spill -v "$(printf "%*s" 5000 "" | tr " " a)" /rpool/home/b',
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
            if i == 0:
                # Single incremental exercises finite hole DRR_FREE, tail DRR_FREE(DMU_OBJECT_END) + DRR_WRITE,
                # and non-raw DRR_SPILL SA resize (5120 -> 9216 B) through strata-zvalidate.
                client.succeed(
                    "fallocate -p -o 262144 -l 262144 /rpool/home/trunc",
                    "truncate -s 700000 /rpool/home/trunc",
                    'setfattr -n user.strata_spill -v "$(printf "%*s" 9000 "" | tr " " b)" /rpool/home/b',
                )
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
        # Flush systemd's default StartLimitBurst=5/10s counter after the 5 starts above.
        client.succeed("systemctl reset-failed strata-backup@home.service")
        for i in range(4):
            client.succeed(f"echo held{i} >> /rpool/home/b", "systemctl start strata-backup@home.service")
        after = server.succeed("zfs list -H -t snapshot -o name -s createtxg tank/strata/client/ds/home").split()
        assert snaps[0] in after and after[0] == snaps[0], after
        assert len(after) == 4 and [s.rsplit("-g", 1)[1] for s in after] == ["3", "7", "8", "9"], after
        held = server.succeed(f"zfs holds -H {' '.join(after)}")
        base_holders = [ln.split()[0] for ln in held.splitlines() if ln.split()[1:2] == ["strata-base"]]
        assert held.count("strata-base") == 1 and base_holders == [after[-1]], held
        server.succeed(f"zfs release other {snaps[0]}")
        client.succeed("echo unheld >> /rpool/home/b", "systemctl start strata-backup@home.service")
        pruned = server.succeed("zfs list -H -t snapshot -o name -s createtxg tank/strata/client/ds/home").split()
        assert snaps[0] not in pruned and len(pruned) == 3 and [s.rsplit("-g", 1)[1] for s in pruned] == ["8", "9", "10"], pruned
        held = server.succeed(f"zfs holds -H {' '.join(pruned)}")
        base_holders = [ln.split()[0] for ln in held.splitlines() if ln.split()[1:2] == ["strata-base"]]
        assert held.count("strata-base") == 1 and base_holders == [pruned[-1]], held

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
        # Raw incremental #2 exercises finite hole DRR_FREE, tail DRR_FREE(DMU_OBJECT_END) + DRR_WRITE,
        # and raw LZ4-compressed DRR_SPILL resize (5120 -> 9216 B; OpenZFS PR #18861 receive_spill fix).
        client.succeed(
            "echo secret-inc > /rpool/secret/f2",
            "fallocate -p -o 262144 -l 262144 /rpool/secret/trunc",
            "truncate -s 700000 /rpool/secret/trunc",
            'setfattr -n user.strata_spill -v "$(printf "%*s" 9000 "" | tr " " b)" /rpool/secret/f',
            "systemctl start strata-backup@secret.service",
        )
        assert len(server.succeed("zfs list -H -t snapshot -o name tank/strata/client/ds/secret").split()) == 2
        # Exercise client-side incremental raw receive (-o origin=) resizing the compressed
        # 5120 -> 9216 B SA spill block (OpenZFS PR #18861 receive_spill fix on the client kernel)
        # before the resumed g3/g4 runs trigger keep=3 pruning of g1.
        secret_snaps = client.succeed("strata snapshots secret | awk 'NR > 1 {print $1}'").split()
        assert (
            len(secret_snaps) == 2 and secret_snaps[0].endswith("-g1") and secret_snaps[1].endswith("-g2")
        ), secret_snaps
        secret_g1, secret_g2 = secret_snaps[0], secret_snaps[1]
        client.succeed(f"strata restore secret {secret_g1} --target rpool/secret-g1")
        assert client.succeed("zfs get -H -o value keystatus rpool/secret-g1").strip() == "unavailable"
        client.succeed(
            "jq --arg d rpool/secret-g1 '.sources.secret.dataset = $d' /etc/strata/client.json > /tmp/secret-inc.json"
        )
        inc_out = client.succeed(
            f"strata --config /tmp/secret-inc.json restore secret {secret_g2} --target rpool/secret-inc 2>&1"
        )
        assert "incrementally" in inc_out, inc_out
        assert client.succeed("zfs get -H -o value origin rpool/secret-inc").strip() == f"rpool/secret-g1@{secret_g1}"
        assert client.succeed("zfs get -H -o value encryptionroot rpool/secret-inc").strip() == "rpool/secret-g1"
        assert client.succeed("zfs get -H -o value keystatus rpool/secret-inc").strip() == "unavailable"
        assert client.succeed("zfs get -H -o value mounted,setuid,devices,exec rpool/secret-inc").split() == [
            "no",
            "off",
            "off",
            "off",
        ]
        client.succeed("echo strata-test-passphrase | zfs load-key rpool/secret-g1", "zfs mount rpool/secret-inc")
        secret_inc_opts = client.succeed("findmnt -no OPTIONS /rpool/secret-inc").strip().split(",")
        assert {"nosuid", "nodev", "noexec"}.issubset(secret_inc_opts), secret_inc_opts
        client.succeed(
            "cmp /rpool/secret/f /rpool/secret-inc/f",
            "cmp /rpool/secret/f2 /rpool/secret-inc/f2",
            "cmp /rpool/secret/trunc /rpool/secret-inc/trunc",
            "test ! -e /rpool/secret-inc/big",
        )
        assert (
            client.succeed("getfattr --only-values --absolute-names -n user.strata_spill /rpool/secret-inc/f")
            == "b" * 9000
        )
        client.succeed(
            "zfs destroy -r rpool/secret-inc",
            "zfs destroy -r rpool/secret-g1",
            "rm -f /tmp/secret-inc.json",
        )
        # Seed a real interrupted raw incremental receive on the server and resume it through Strata.
        bm = client.succeed("zfs list -H -t bookmark -o name rpool/secret").strip()
        client.succeed(
            "dd if=/dev/urandom of=/rpool/secret/big bs=1M count=8 status=none",
            "zfs snapshot rpool/secret@strata_secret_20261202T000000Z",
            f"(zfs send -L -c -w -i {bm} rpool/secret@strata_secret_20261202T000000Z || true) | head -c 524288 > /tmp/raw-part.zfs",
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
        assert client.succeed("zfs get -H -o value mounted,setuid,devices,exec rpool/secret-restored").split() == [
            "no",
            "off",
            "off",
            "off",
        ]
        client.succeed("echo strata-test-passphrase | zfs load-key rpool/secret-restored", "zfs mount rpool/secret-restored")
        secret_opts = client.succeed("findmnt -no OPTIONS /rpool/secret-restored").strip().split(",")
        assert {"nosuid", "nodev", "noexec"}.issubset(secret_opts), secret_opts
        client.succeed("diff -r /rpool/secret /rpool/secret-restored")
        assert (
            client.succeed("getfattr --only-values --absolute-names -n user.strata_spill /rpool/secret-restored/f")
            == "b" * 9000
        )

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
        rc, _ = server.execute("strata-zvalidate --fromguid 0 --require-raw < /tmp/good.zfs > /dev/null")
        assert rc == 1, f"expected non-raw rejected under --require-raw exit 1, got {rc}"
        server.succeed(f"zfs send -w {ssnap} | strata-zvalidate --fromguid 0 --require-raw > /dev/null")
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
        assert client.succeed("zfs get -H -o value mounted,setuid,devices,exec rpool/restored").split() == [
            "yes",
            "off",
            "off",
            "off",
        ]
        restored_opts = client.succeed("findmnt -no OPTIONS /rpool/restored").strip().split(",")
        assert {"nosuid", "nodev", "noexec"}.issubset(restored_opts), restored_opts
        client.succeed("diff -r /rpool/home /rpool/restored")
        assert (
            client.succeed("getfattr --only-values --absolute-names -n user.strata_spill /rpool/restored/b")
            == "b" * 9000
        )
        client.succeed("strata restore vol latest --target rpool/vol-restored")
        client.succeed("udevadm settle")
        client.succeed("cmp -n 16777216 /dev/zvol/rpool/vol /dev/zvol/rpool/vol-restored")
        snaps_out = client.succeed("strata restore snaps latest --target rpool/snaps-restored 2>&1")
        assert "incrementally" in snaps_out, snaps_out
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
        assert client.succeed("zfs get -H -o value canmount,mounted rpool/home").split() == ["on", "yes"]
        assert client.succeed("zfs get -H -o value com.example:tag rpool/home").strip() == "kept"
        assert "user strata" in client.succeed("zfs allow rpool/home")
        client.succeed(f"zfs destroy -r {old}")
        # Subsequent unprivileged timer backup succeeds without re-running strata-client-init.
        client.succeed("systemctl reset-failed strata-backup@home.service strata-backup@snaps.service")
        client.succeed("echo after-replace >> /rpool/home/b", "systemctl start strata-backup@home.service")
        # Incremental local clone replace: promote lets `zfs destroy -r <old>` succeed and preserves `zfs allow`.
        client.succeed(
            "echo z > /rpool/snaps/z",
            "zfs snapshot rpool/snaps@autosnap_3_hourly",
            "systemctl start strata-backup@snaps.service",
        )
        snaps_rep_out = client.succeed("strata restore snaps latest --target rpool/snaps-rep --replace --yes 2>&1")
        assert "incrementally" in snaps_rep_out, snaps_rep_out
        old_snaps = client.succeed("zfs list -H -o name | grep '^rpool/snaps-strata-old-'").strip()
        assert client.succeed("zfs get -H -o value origin rpool/snaps").strip() == "-"
        assert "user strata" in client.succeed("zfs allow rpool/snaps")
        client.succeed(f"zfs destroy -r {old_snaps}")
        client.succeed(
            "echo post-promote > /rpool/snaps/post",
            "zfs snapshot rpool/snaps@autosnap_4_hourly",
            "systemctl start strata-backup@snaps.service",
        )

    with subtest("block file source: mountd dir_fd, ZFS properties, stat skip, heartbeat, incremental resync, full and delta restore"):
        client.succeed("systemctl start strata-backup@vmimg.service")
        vsnaps = server.succeed("zfs list -H -t snapshot -o name -s createtxg tank/strata/client/blk/vmimg").split()
        assert len(vsnaps) == 1 and vsnaps[0].endswith("-g1"), vsnaps
        assert server.succeed("zfs get -Hp -o value recordsize tank/strata/client/blk/vmimg").strip() == "65536"
        assert server.succeed("zfs get -H -o value direct tank/strata/client/blk/vmimg").strip() == "disabled"
        assert server.succeed("zfs get -H -o value compression tank/strata/client/blk/vmimg").strip() == "zstd-3"
        assert server.succeed("zfs get -H -o value checksum tank/strata/client/blk/vmimg").strip() == "blake3"
        assert server.succeed("zfs get -H -o value dedup tank/strata/client/blk/vmimg").strip() == "off"
        assert server.succeed("zfs get -H -o value logbias tank/strata/client/blk/vmimg").strip() == "throughput"
        assert server.succeed("zfs get -H -o value mountpoint tank/strata/client/blk/vmimg").strip() == "legacy"
        vmimg_mnt = server.succeed("findmnt -no SOURCE,FSTYPE,OPTIONS /var/lib/strata/blk/client/vmimg").split()
        assert vmimg_mnt[0] == "tank/strata/client/blk/vmimg" and vmimg_mnt[1] == "zfs", vmimg_mnt
        assert {"rw", "nosuid", "nodev", "noexec", "noatime"}.issubset(vmimg_mnt[2].split(",")), vmimg_mnt
        assert server.succeed("stat -c '%U:%G %a' /var/lib/strata/blk").strip() == "root:root 700"
        assert server.succeed("zfs get -H -o value strata:in_progress tank/strata/client/blk/vmimg").strip() == "-"
        assert server.succeed(f"zfs get -H -o value strata:interval {vsnaps[0]}").strip() == "3900"
        for fname in ("data", "hashes", "hashes.l1"):
            st = server.succeed(f"stat -c '%U:%G %a' /var/lib/strata/blk/client/vmimg/{fname}").strip()
            assert st == "strata-zfs:strata-zfs 400", f"{fname}: {st}"
        assert server.succeed("zfs list -H -o name -d 1 tank/strata/_clones").split() == ["tank/strata/_clones"]
        client.wait_until_succeeds(
            'out=$(zfs list -H -t snapshot -o name rpool/files) && test -z "$out"',
            timeout=dt.timedelta(seconds=30),
        )
        assert "ZFS snapshot capture of" not in client.succeed("journalctl -u strata-open.service --no-pager")
        # Unchanged file (mtime > 1 tick in the past) skips without creating a new snapshot.
        client.succeed("systemctl start strata-backup@vmimg.service")
        client.succeed("journalctl -u strata-backup@vmimg.service --no-pager | grep -q 'unchanged since gen 1; skipping backup'")
        assert len(server.succeed("zfs list -H -t snapshot -o name tank/strata/client/blk/vmimg").split()) == 1
        # Changing interval_secs in vmimg.stat.json triggers a zero-read heartbeat commit
        # without opening /rpool/files/vm.img or creating a temporary rpool/files ZFS snapshot.
        stat_before = json.loads(client.succeed("cat /var/lib/strata-client/vmimg.stat.json"))
        assert (
            stat_before["server_gen"] == 1
            and stat_before["interval_secs"] == 3900
            and stat_before["head_snapshot"] == vsnaps[0].split("@", 1)[1]
        ), (stat_before, vsnaps)
        client.succeed(
            "jq '.interval_secs = 60' /var/lib/strata-client/vmimg.stat.json > /var/lib/strata-client/vmimg.stat.json.tmp",
            "chown strata:strata /var/lib/strata-client/vmimg.stat.json.tmp",
            "chmod 0600 /var/lib/strata-client/vmimg.stat.json.tmp",
            "mv /var/lib/strata-client/vmimg.stat.json.tmp /var/lib/strata-client/vmimg.stat.json",
        )
        rpool_hist_before = sum(
            1
            for line in client.succeed("zpool history rpool").splitlines()
            if "snapshot" in line and "rpool/files@strata-file-" in line
        )
        assert rpool_hist_before == 1, rpool_hist_before
        open_log_before = client.succeed("journalctl -u strata-open.service --no-pager")
        client.succeed("systemctl start strata-backup@vmimg.service")
        hb_log = client.succeed("journalctl -u strata-backup@vmimg.service --no-pager")
        assert "unchanged since gen 1; committed heartbeat" in hb_log, hb_log
        rpool_hist_after = sum(
            1
            for line in client.succeed("zpool history rpool").splitlines()
            if "snapshot" in line and "rpool/files@strata-file-" in line
        )
        assert rpool_hist_after == rpool_hist_before, (rpool_hist_before, rpool_hist_after)
        assert client.succeed("journalctl -u strata-open.service --no-pager") == open_log_before
        vsnaps = server.succeed("zfs list -H -t snapshot -o name -s createtxg tank/strata/client/blk/vmimg").split()
        assert len(vsnaps) == 2 and vsnaps[-1].endswith("-g2"), vsnaps
        assert server.succeed("zfs get -H -o value strata:in_progress tank/strata/client/blk/vmimg").strip() == "-"
        assert server.succeed(f"zfs get -H -o value strata:interval {vsnaps[-1]}").strip() == "3900"
        assert "strata-base" in server.succeed(f"zfs holds -H {vsnaps[-1]}")
        assert "strata-base" not in server.succeed(f"zfs holds -H {vsnaps[0]}")
        for fname in ("data", "hashes", "hashes.l1"):
            st = server.succeed(f"stat -c '%U:%G %a' /var/lib/strata/blk/client/vmimg/{fname}").strip()
            assert st == "strata-zfs:strata-zfs 400", f"{fname}: {st}"
        stat_after = json.loads(client.succeed("cat /var/lib/strata-client/vmimg.stat.json"))
        assert (
            stat_after["server_gen"] == 2
            and stat_after["interval_secs"] == 3900
            and stat_after["head_snapshot"] == vsnaps[-1].split("@", 1)[1]
            and stat_after["meta"] == stat_before["meta"]
        ), (stat_before, stat_after, vsnaps)
        # Modify block 1, punch a 1 MiB hole at 4 MiB, and grow to an unaligned 9 MiB + 12345 byte size.
        client.succeed(
            "dd if=/dev/urandom of=/rpool/files/vm.img bs=64K seek=1 count=1 conv=notrunc status=none",
            "fallocate -p -o 4194304 -l 1048576 /rpool/files/vm.img",
            "dd if=/dev/urandom of=/rpool/files/vm.img bs=1M seek=8 count=1 conv=notrunc status=none",
            "dd if=/dev/urandom of=/rpool/files/vm.img bs=12345 count=1 seek=9437184 oflag=seek_bytes conv=notrunc status=none",
        )
        client.succeed("systemctl start strata-backup@vmimg.service")
        rpool_hist_mut = sum(
            1
            for line in client.succeed("zpool history rpool").splitlines()
            if "snapshot" in line and "rpool/files@strata-file-" in line
        )
        assert rpool_hist_mut == rpool_hist_before + 1, (rpool_hist_before, rpool_hist_mut)
        vsnaps = server.succeed("zfs list -H -t snapshot -o name -s createtxg tank/strata/client/blk/vmimg").split()
        assert len(vsnaps) == 3 and vsnaps[-1].endswith("-g3"), vsnaps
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
        delta_out = client.succeed(f"strata --restore-token '{btok}' restore vmimg latest --to /tmp/vmimg-full.img --delta --yes 2>&1")
        assert "2 written, 0 discarded, 143 unchanged" in delta_out, delta_out
        client.succeed("cmp /rpool/files/vm.img /tmp/vmimg-full.img")
        rep_err = client.fail(f"strata --restore-token '{btok}' restore vmimg latest --replace --yes 2>&1")
        assert "ReadWrite" in rep_err or "Forbidden" in rep_err, rep_err
        server.succeed("strata-server restore-token revoke client")
        assert server.succeed("zfs list -H -o name -d 1 tank/strata/_clones").split() == ["tank/strata/_clones"]
        client.succeed("rm -f /tmp/vmimg-full.img")

    with subtest("mountpoint=legacy prevents canmount=on descendant auto-mount during MountOpen and zfs mount -a"):
        vsnap = server.succeed("zfs list -H -t snapshot -o name -s createtxg tank/strata/client/blk/vmimg").split()[-1]
        # As delegated non-root strata-zfs, create canmount=on children under blk and _clones.
        server.succeed(
            'zfs_bin=$(command -v zfs) && runuser -u strata-zfs -- "$zfs_bin" create tank/strata/client/blk/vmimg/roguechild',
            f'zfs_bin=$(command -v zfs) && runuser -u strata-zfs -- "$zfs_bin" clone {vsnap} tank/strata/_clones/z-000000000000beef',
            'zfs_bin=$(command -v zfs) && runuser -u strata-zfs -- "$zfs_bin" create tank/strata/_clones/z-000000000000beef/rogueclonechild',
        )
        for ds in (
            "tank/strata/client/blk/vmimg/roguechild",
            "tank/strata/_clones/z-000000000000beef",
            "tank/strata/_clones/z-000000000000beef/rogueclonechild",
        ):
            assert server.succeed(f"zfs get -H -o value canmount,mountpoint,mounted {ds}").split() == [
                "on",
                "legacy",
                "no",
            ], ds
            server.fail(f'zfs_bin=$(command -v zfs) && runuser -u strata-zfs -- "$zfs_bin" set mountpoint=/tmp/pwn {ds}')
            server.fail(f'zfs_bin=$(command -v zfs) && runuser -u strata-zfs -- "$zfs_bin" set canmount=noauto {ds}')

        # Unmount and re-open vmimg via strata-mountd MountOpen + zfs mount -a: roguechild must stay unmounted.
        server.succeed("/etc/strata-disk-push.py unmount tank/strata/client/blk/vmimg")
        assert server.succeed("zfs get -H -o value mounted tank/strata/client/blk/vmimg").strip() == "no"
        server.succeed(
            "/etc/strata-disk-push.py mount-open tank/strata/client/blk/vmimg rw",
            "/etc/strata-disk-push.py mount-open tank/strata/_clones/z-000000000000beef ro",
            "zfs mount -a",
        )
        clone_mnt = server.succeed("findmnt -no SOURCE,FSTYPE,OPTIONS /run/strata-mountd/z-000000000000beef").split()
        assert clone_mnt[0] == "tank/strata/_clones/z-000000000000beef" and clone_mnt[1] == "zfs", clone_mnt
        assert {"ro", "nosuid", "nodev", "noexec", "noatime"}.issubset(clone_mnt[2].split(",")), clone_mnt
        mounted_sources = set(server.succeed("findmnt -t zfs -no SOURCE").splitlines())
        for rogue in (
            "tank/strata/client/blk/vmimg/roguechild",
            "tank/strata/_clones/z-000000000000beef/rogueclonechild",
        ):
            assert server.succeed(f"zfs get -H -o value mountpoint,mounted {rogue}").split() == ["legacy", "no"], rogue
            assert rogue not in mounted_sources, mounted_sources
        server.fail("test -e /var/lib/strata/blk/client/vmimg/roguechild")
        server.fail("test -e /run/strata-mountd/z-000000000000beef/rogueclonechild")
        server.succeed(
            "/etc/strata-disk-push.py unmount tank/strata/_clones/z-000000000000beef",
            "zfs destroy tank/strata/_clones/z-000000000000beef/rogueclonechild",
            "zfs destroy tank/strata/_clones/z-000000000000beef",
            "zfs destroy tank/strata/client/blk/vmimg/roguechild",
        )
        assert server.succeed("zfs list -H -o name -d 1 tank/strata/_clones").split() == ["tank/strata/_clones"]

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
        client.succeed("systemctl reset-failed strata-backup@vmimg.service")
        client.succeed(
            "dd if=/dev/urandom of=/rpool/files/vm.img bs=64K count=1 conv=notrunc status=none",
            "systemctl start strata-backup@vmimg.service",
        )
        vhead = client.succeed("strata snapshots vmimg | awk 'END {print $1}'").strip()
        vsib = "tank/strata/client/blk/vmimg.g" + vhead.rsplit("-g", 1)[1]
        assert vsib.endswith(".g4"), vsib
        assert server.succeed(f"zfs get -H -o value origin {vsib}").strip() == "-"
        assert server.succeed("zfs get -H -o value origin tank/strata/client/blk/vmimg").strip() == "-"
        assert server.succeed("zfs get -H -o value strata:rebase:vmimg tank/strata/client/blk").strip() == "-"
        assert server.succeed("zfs list -H -o name -d 1 tank/strata/_clones").split() == ["tank/strata/_clones"]
        client.succeed("strata restore vmimg latest --to /tmp/vmimg-g4.img", "cmp /rpool/files/vm.img /tmp/vmimg-g4.img")
        for _ in range(3):
            client.succeed(
                "dd if=/dev/urandom of=/rpool/files/vm.img bs=64K count=1 conv=notrunc status=none",
                "systemctl start strata-backup@vmimg.service",
            )
        server.fail("zfs list tank/strata/client/blk/vmimg")
        out = client.succeed("strata sources")
        assert out.count("vmimg") == 1, out
        client.succeed("rm -f /tmp/vmimg-g1.img /tmp/vmimg-g4.img")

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
        client.succeed("systemctl reset-failed strata-backup@home.service")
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
        assert rwp == "", rwp
        assert server.succeed("systemctl show -p LimitNOFILESoft --value strata-zfsd.service").strip() == "16384"
        assert server.succeed("systemctl show -p LimitNOFILE --value strata-zfsd.service").strip() == "16384"
        assert server.succeed("stat -c '%U:%G %a' /var/lib/strata/server").strip() == "root:root 755"
        assert server.succeed("systemctl show -p RestrictAddressFamilies --value strata-mountd.service").strip() == "AF_UNIX"
        assert set(server.succeed("systemctl show -p IPAddressDeny --value strata-mountd.service").split()) in (
            {"0.0.0.0/0", "::/0"},
            {"any"},
        )
        assert server.succeed("systemctl show -p RuntimeDirectoryPreserve --value strata-mountd.service").strip() == "yes"
        assert client.succeed("systemctl show -p User --value strata-backup@home").strip() == "strata"
        assert client.succeed("systemctl show -p StateDirectory --value strata-backup@vmimg").strip() == "strata-client"
        assert client.succeed("systemctl show -p RestrictAddressFamilies --value strata-open.service").strip() == "AF_UNIX"
        assert set(client.succeed("systemctl show -p IPAddressDeny --value strata-open.service").split()) in (
            {"0.0.0.0/0", "::/0"},
            {"any"},
        )
        assert client.succeed("systemctl show -p RuntimeDirectory --value strata-open.service").strip() == "strata-open"
        assert client.succeed("systemctl show -p RuntimeDirectoryPreserve --value strata-open.service").strip() == "yes"
        assert client.succeed("stat -c '%U:%G %a' /run/strata-open").strip() == "root:root 700"
        assert "LoadCredential=" not in client.succeed("systemctl cat strata-client-net@.service")
        assert client.succeed("systemctl show -p Nice --value strata-client-net@0.service").strip() == "10"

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

    with subtest("multi-dataset disk source: depth-2 mountd, atomic lzc_snapshot, strata-restore full+delta, rebase, prune"):
        g1 = server.succeed("/etc/strata-disk-push.py push sysdisk 0x11 0x22").strip()
        assert g1.endswith("-g1"), g1
        g2 = server.succeed("/etc/strata-disk-push.py push sysdisk 0x11 0x33 /tmp/disk-exp").strip()
        assert g2.endswith("-g2"), g2

        assert server.succeed("zfs get -H -o value strata:kind tank/strata/client/blk/sysdisk").strip() == "disk"
        assert server.succeed("zfs get -H -o value strata:in_progress tank/strata/client/blk/sysdisk").strip() == "-"
        assert server.succeed("zfs get -H -o value mountpoint tank/strata/client/blk/sysdisk").strip() == "legacy"
        sysdisk_mnt = server.succeed("findmnt -no SOURCE,FSTYPE,OPTIONS /var/lib/strata/blk/client/sysdisk").split()
        assert sysdisk_mnt[0] == "tank/strata/client/blk/sysdisk" and sysdisk_mnt[1] == "zfs", sysdisk_mnt
        assert {"rw", "nosuid", "nodev", "noexec", "noatime"}.issubset(sysdisk_mnt[2].split(",")), sysdisk_mnt
        assert server.succeed("stat -c '%U:%G %a' /var/lib/strata/blk-parts").strip() == "root:root 700"
        assert server.succeed("stat -c '%U:%G %a' /var/lib/strata/blk/client/sysdisk/layout.json").strip() == "strata-zfs:strata-zfs 400"
        txgs = {server.succeed(f"zfs get -Hp -o value createtxg tank/strata/client/blk/sysdisk@{g2}").strip()}
        for part in ("p1_esp", "p2_os"):
            pds = f"tank/strata/client/blk/sysdisk/{part}"
            assert server.succeed(f"zfs get -Hp -o value recordsize {pds}").strip() == "65536"
            assert server.succeed(f"zfs get -H -o value direct {pds}").strip() == "disabled"
            assert server.succeed(f"zfs get -H -o value compression {pds}").strip() == "zstd-3"
            assert server.succeed(f"zfs get -H -o value checksum {pds}").strip() == "blake3"
            assert server.succeed(f"zfs get -H -o value mountpoint {pds}").strip() == "legacy"
            pmnt = server.succeed(f"findmnt -no SOURCE,FSTYPE,OPTIONS /var/lib/strata/blk-parts/client/sysdisk/{part}").split()
            assert pmnt[0] == pds and pmnt[1] == "zfs", pmnt
            assert {"rw", "nosuid", "nodev", "noexec", "noatime"}.issubset(pmnt[2].split(",")), pmnt
            server.fail(f"test -e /var/lib/strata/blk/client/sysdisk/{part}")
            txgs.add(server.succeed(f"zfs get -Hp -o value createtxg {pds}@{g2}").strip())
            assert "strata-base" in server.succeed(f"zfs holds -H {pds}@{g2}")
            for fname in ("data", "hashes", "hashes.l1"):
                st = server.succeed(f"stat -c '%U:%G %a' /var/lib/strata/blk-parts/client/sysdisk/{part}/{fname}").strip()
                assert st == "strata-zfs:strata-zfs 400", f"{part}/{fname}: {st}"
        assert len(txgs) == 1, f"expected atomic single-TXG snapshot across disk+partitions, got {txgs}"
        assert "strata-base" in server.succeed(f"zfs holds -H tank/strata/client/blk/sysdisk@{g2}")
        assert "strata-base" not in server.succeed(f"zfs holds -H tank/strata/client/blk/sysdisk@{g1}")

        exp_p1_sha = server.succeed("sha256sum /tmp/disk-exp/p1_esp.bin | awk '{print $1}'").strip()
        exp_p2_sha = server.succeed("sha256sum /tmp/disk-exp/p2_os.bin | awk '{print $1}'").strip()

        dtok = server.succeed("strata-server restore-token client --ttl 10m").strip()
        src_out = client.succeed(
            f"strata-restore --server server:7420 --server-pubkey '${serverPub}' --client client --restore-token '{dtok}' sources"
        )
        assert "sysdisk" in src_out and "Disk" in src_out, src_out

        # Full restore onto a larger 12 MiB raw disk image + verify GPT signatures and partition digests.
        client.succeed("truncate -s 12M /tmp/sysdisk-full.img")
        client.succeed(
            f"strata-restore --server server:7420 --server-pubkey '${serverPub}' --client client "
            f"--restore-token '{dtok}' disk sysdisk latest --target /tmp/sysdisk-full.img --verify --yes"
        )
        assert client.succeed("dd if=/tmp/sysdisk-full.img bs=1 skip=512 count=8 status=none") == "EFI PART"
        assert client.succeed("dd if=/tmp/sysdisk-full.img bs=1 skip=12582400 count=8 status=none") == "EFI PART"
        got_p1_sha = client.succeed("dd if=/tmp/sysdisk-full.img bs=1M skip=1 count=1 status=none | sha256sum | awk '{print $1}'").strip()
        got_p2_sha = client.succeed("dd if=/tmp/sysdisk-full.img bs=1M skip=2 count=2 status=none | sha256sum | awk '{print $1}'").strip()
        assert got_p1_sha == exp_p1_sha and got_p2_sha == exp_p2_sha, (got_p1_sha, exp_p1_sha, got_p2_sha, exp_p2_sha)

        # Mutate 64 KiB in p2_os and run Delta restore via offline recoveryPublicKeys.
        client.succeed("dd if=/dev/urandom of=/tmp/sysdisk-full.img bs=64K seek=32 count=1 conv=notrunc status=none")
        disk_delta_out = client.succeed(
            "strata-restore --server server:7420 --server-pubkey '${serverPub}' --client client "
            "--key-file /etc/strata-recovery.key disk sysdisk latest --target /tmp/sysdisk-full.img --delta --verify --yes"
        )
        assert "1 blocks written, 0 discarded, 47 unchanged" in disk_delta_out, disk_delta_out
        got_p2_delta = client.succeed("dd if=/tmp/sysdisk-full.img bs=1M skip=2 count=2 status=none | sha256sum | awk '{print $1}'").strip()
        assert got_p2_delta == exp_p2_sha, (got_p2_delta, exp_p2_sha)

        # Single-partition extraction via `strata-restore volume --partition`.
        client.succeed(
            f"strata-restore --server server:7420 --server-pubkey '${serverPub}' --client client "
            f"--restore-token '{dtok}' volume sysdisk latest --partition p2_os --to /tmp/sysdisk-p2.img --verify --yes"
        )
        assert client.succeed("sha256sum /tmp/sysdisk-p2.img | awk '{print $1}'").strip() == exp_p2_sha
        server.succeed("strata-server restore-token revoke client")
        client.succeed("rm -f /tmp/sysdisk-full.img /tmp/sysdisk-p2.img")
        assert server.succeed("zfs list -H -o name -d 1 tank/strata/_clones").split() == ["tank/strata/_clones"]

        # Independent-sibling rebase (<disk>.g<N>) + retention prune + strata-server forget.
        server.succeed(f"/etc/strata-disk-push.py rebase sysdisk {g1}")
        assert server.succeed("zfs get -H -o value strata:rebase:sysdisk tank/strata/client/blk").strip() != "-"
        g3 = server.succeed("/etc/strata-disk-push.py push sysdisk 0x11 0x44").strip()
        assert g3.endswith("-g3"), g3
        for ds in (
            "tank/strata/client/blk/sysdisk.g3",
            "tank/strata/client/blk/sysdisk.g3/p1_esp",
            "tank/strata/client/blk/sysdisk.g3/p2_os",
        ):
            assert server.succeed(f"zfs get -H -o value origin {ds}").strip() == "-"
        assert server.succeed("zfs get -H -o value strata:rebase:sysdisk tank/strata/client/blk").strip() == "-"
        assert server.succeed("zfs list -H -o name -d 1 tank/strata/_clones").split() == ["tank/strata/_clones"]

        for seed in ("0x55", "0x66", "0x77"):
            server.succeed(f"/etc/strata-disk-push.py push sysdisk 0x11 {seed}")
        # With keep=3, dailies=0, the abandoned original sysdisk member is pruned cleanly.
        server.fail("zfs list tank/strata/client/blk/sysdisk")
        for ds in (
            "tank/strata/client/blk/sysdisk.g3",
            "tank/strata/client/blk/sysdisk.g3/p1_esp",
            "tank/strata/client/blk/sysdisk.g3/p2_os",
        ):
            kept = server.succeed(f"zfs list -H -t snapshot -o name -s createtxg {ds}").split()
            assert len(kept) == 3 and kept[-1].endswith("-g6"), (ds, kept)

    with subtest("server scrub report & RO manifest verification"):
        # Pre-scrub: pool has never been scrubbed, so scrub-report flags never-scrubbed and exits 1.
        rc, pre_out = server.execute("strata-server scrub-report --json 2>/tmp/scrub-pre.err")
        assert rc == 1, f"expected pre-scrub exit 1, got {rc}: {pre_out}"
        pre = json.loads(pre_out)
        assert not pre["ok"] and pre["poolOnline"] and pre["scrubStale"], pre
        assert server.succeed("cat /tmp/scrub-pre.err").startswith("<4>")

        # Run a real ZFS scrub and execute the hardened non-root strata-scrub-report.service.
        server.succeed("zpool scrub -w tank")
        server.succeed("systemctl start strata-scrub-report.service")
        assert server.succeed("systemctl show -p User --value strata-scrub-report.service").strip() == "strata-zfs"
        assert server.succeed("stat -c %a /var/lib/strata-metrics/strata-scrub.prom").strip() == "644"
        prom = server.succeed("cat /var/lib/strata-metrics/strata-scrub.prom")
        assert 'strata_pool_online{pool="tank"} 1' in prom, prom
        assert 'strata_pool_unhealthy_vdevs{pool="tank"} 0' in prom, prom
        assert 'strata_pool_scrub_stale{pool="tank"} 0' in prom, prom
        assert 'strata_manifest_verify_ok{client="client",source="vmimg"} 1' in prom, prom
        assert 'strata_manifest_verify_ok{client="client",source="sysdisk"} 1' in prom, prom
        assert server.succeed("zfs list -H -o name -d 1 tank/strata/_clones").split() == ["tank/strata/_clones"]

        # Enriched status includes pool health / last-scrub summary in both text and JSON modes.
        st_txt = server.succeed("strata-server status")
        assert "pool tank: ONLINE" in st_txt and "last scrub:" in st_txt, st_txt
        st_json = json.loads(server.succeed("strata-server status --json"))
        assert (
            st_json["pool"]["state"] == "ONLINE"
            and st_json["pool"]["scanState"] == "Finished"
            and st_json["pool"]["errorCount"] == 0
            and st_json["pool"]["vdevErrors"]["unhealthyVdevs"] == 0
        ), st_json

        # Full-data RO verification across all block and disk head snapshots.
        full_out = server.succeed("strata-server scrub-report --verify-data --json 2>/tmp/scrub-data.err")
        full_rep = json.loads(full_out)
        assert full_rep["ok"] and not full_rep["scrubStale"], full_rep
        by_src = {(m["client"], m["source"]): m for m in full_rep["manifests"]}
        assert by_src[("client", "vmimg")]["ok"] and by_src[("client", "vmimg")]["blocksChecked"] > 0, by_src
        assert by_src[("client", "sysdisk")]["ok"] and len(by_src[("client", "sysdisk")]["partitions"]) == 2, by_src
        assert server.succeed("zfs list -H -o name -d 1 tank/strata/_clones").split() == ["tank/strata/_clones"]

        # Negative corruption check: corrupt hashes.l1 on a scratch block dataset and confirm exit 1.
        server.succeed(
            "zfs create -o recordsize=64K -o direct=disabled -o compression=zstd-3 -o checksum=blake3 tank/strata/client/blk/corrupttest",
            "install -d -m 0700 /var/lib/strata/blk/client/corrupttest",
            "mount -t zfs -o nosuid,nodev,noexec,noatime tank/strata/client/blk/corrupttest /var/lib/strata/blk/client/corrupttest",
            "cp /var/lib/strata/blk-parts/client/sysdisk.g3/p1_esp/data /var/lib/strata/blk-parts/client/sysdisk.g3/p1_esp/hashes /var/lib/strata/blk-parts/client/sysdisk.g3/p1_esp/hashes.l1 /var/lib/strata/blk/client/corrupttest/",
            "chmod 0600 /var/lib/strata/blk/client/corrupttest/hashes.l1",
            "printf '\\xde\\xad\\xbe\\xef\\xca\\xfe\\xba\\xbe' | dd of=/var/lib/strata/blk/client/corrupttest/hashes.l1 bs=1 seek=64 count=8 conv=notrunc status=none",
            "chown -R strata-zfs:strata-zfs /var/lib/strata/blk/client/corrupttest",
            "chmod 0700 /var/lib/strata/blk/client/corrupttest",
            "chmod 0400 /var/lib/strata/blk/client/corrupttest/data /var/lib/strata/blk/client/corrupttest/hashes /var/lib/strata/blk/client/corrupttest/hashes.l1",
            "zfs snapshot tank/strata/client/blk/corrupttest@strata-20261225T000000Z-g1",
        )
        rc, bad_out = server.execute("strata-server scrub-report --verify-manifests --json 2>/tmp/scrub-bad.err")
        assert rc == 1, f"expected corrupted manifest exit 1, got {rc}: {bad_out}"
        bad_rep = json.loads(bad_out)
        assert not bad_rep["ok"], bad_rep
        bad_by_src = {(m["client"], m["source"]): m for m in bad_rep["manifests"]}
        assert not bad_by_src[("client", "corrupttest")]["ok"] and bad_by_src[("client", "corrupttest")]["l1MismatchCount"] >= 1, bad_by_src
        assert bad_by_src[("client", "sysdisk")]["ok"] and bad_by_src[("client", "vmimg")]["ok"], bad_by_src
        assert server.succeed("zfs list -H -o name -d 1 tank/strata/_clones").split() == ["tank/strata/_clones"]
        server.succeed(
            "strata-server forget client/corrupttest --yes",
            "rm -f /tmp/scrub-pre.err /tmp/scrub-data.err /tmp/scrub-bad.err",
        )
        server.fail("zfs list tank/strata/client/blk/corrupttest")

    with subtest("forget multi-dataset disk source"):
        server.succeed("strata-server forget client/sysdisk --yes")
        server.fail("zfs list tank/strata/client/blk/sysdisk.g3")
        assert "sysdisk" not in server.succeed("strata-server status")
        server.succeed("rm -rf /tmp/disk-exp")

    with subtest("encrypted server pool/strata: non-raw vs raw backup and restore"):
        server.succeed(
            "systemctl stop strata-netd.socket strata-zfsd.socket strata-admin.socket strata-mountd.socket "
            "strata-netd.service strata-zfsd.service strata-mountd.service"
        )
        # Release strata-base holds before tearing down the unencrypted tree so zfs destroy -r succeeds.
        for line in server.succeed("zfs list -H -r -t snapshot -o name,userrefs tank/strata").splitlines():
            snap, refs = line.split()
            if refs.isdigit() and int(refs) > 0:
                for hline in server.succeed(f"zfs holds -H {snap}").splitlines():
                    server.succeed(f"zfs release {hline.split()[1]} {snap}")
        server.succeed("zfs destroy -r tank/strata")
        server.succeed(
            "printf 'server-root-passphrase\\n' | zfs create -o canmount=off -o encryption=on -o keyformat=passphrase -o keylocation=prompt tank/strata"
        )
        assert server.succeed("zfs get -H -o value encryption tank/strata").strip() != "off"
        assert server.succeed("zfs get -H -o value keystatus tank/strata").strip() == "available"
        server.succeed("systemctl restart strata-init.service")
        server.succeed(
            "systemctl start strata-mountd.socket strata-zfsd.socket strata-admin.socket strata-netd.socket "
            "strata-mountd.service strata-zfsd.service strata-netd.service"
        )
        server.wait_for_unit("strata-zfsd.service")
        server.wait_for_unit("strata-netd.service")

        client.succeed("systemctl reset-failed strata-backup@home.service strata-backup@secret.service")
        client.succeed("systemctl start strata-backup@home.service")
        client.succeed("systemctl start strata-backup@secret.service")

        assert server.succeed("zfs get -H -o value encryption tank/strata/client/ds/home").strip() != "off"
        assert server.succeed("zfs get -H -o value encryptionroot tank/strata/client/ds/home").strip() == "tank/strata"
        assert server.succeed("zfs get -H -o value encryption tank/strata/client/ds/secret").strip() != "off"
        assert (
            server.succeed("zfs get -H -o value encryptionroot tank/strata/client/ds/secret").strip()
            == "tank/strata/client/ds/secret"
        )
        assert server.succeed("zfs get -H -o value keystatus tank/strata/client/ds/secret").strip() == "unavailable"

        # Non-raw backup under an encrypted server root must restore as plain unencrypted (no load-key).
        client.succeed("strata restore home latest --target rpool/home-encsrv")
        assert client.succeed("zfs get -H -o value encryption rpool/home-encsrv").strip() == "off"
        assert client.succeed("zfs get -H -o value mounted,setuid,devices,exec rpool/home-encsrv").split() == [
            "yes",
            "off",
            "off",
            "off",
        ]
        encsrv_opts = client.succeed("findmnt -no OPTIONS /rpool/home-encsrv").strip().split(",")
        assert {"nosuid", "nodev", "noexec"}.issubset(encsrv_opts), encsrv_opts
        client.succeed("diff -r /rpool/home /rpool/home-encsrv")
        assert (
            client.succeed("getfattr --only-values --absolute-names -n user.strata_spill /rpool/home-encsrv/b")
            == "b" * 9000
        )

        # Client-encrypted raw backup under an encrypted server root stays raw and requires the client key.
        client.succeed("strata restore secret latest --target rpool/secret-encsrv")
        assert client.succeed("zfs get -H -o value encryption rpool/secret-encsrv").strip() != "off"
        assert client.succeed("zfs get -H -o value keystatus rpool/secret-encsrv").strip() == "unavailable"
        assert client.succeed("zfs get -H -o value mounted,setuid,devices,exec rpool/secret-encsrv").split() == [
            "no",
            "off",
            "off",
            "off",
        ]
        client.succeed(
            "echo strata-test-passphrase | zfs load-key rpool/secret-encsrv",
            "zfs mount rpool/secret-encsrv",
            "diff -r /rpool/secret /rpool/secret-encsrv",
        )
        secret_encsrv_opts = client.succeed("findmnt -no OPTIONS /rpool/secret-encsrv").strip().split(",")
        assert {"nosuid", "nodev", "noexec"}.issubset(secret_encsrv_opts), secret_encsrv_opts
        assert (
            client.succeed("getfattr --only-values --absolute-names -n user.strata_spill /rpool/secret-encsrv/f")
            == "b" * 9000
        )
  '';
}
