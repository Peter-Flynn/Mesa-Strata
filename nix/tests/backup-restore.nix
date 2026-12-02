# Real ZFS end to end: Option C TLS 1.3 Server-RPK + Ed25519 auth, dataset and zvol backups,
# incrementals, holds, retention, server isolation properties, listing, restore, snapshotPattern,
# key rotation, no lockout, and Role::RestoreOnly (offline recovery key + ephemeral restore-token).
self:
{ lib, ... }:
let
  # Test-only Ed25519 keypairs for the NixOS KVM VM test.
  serverPriv = "ed25519-priv:38722772d13334c0161c211d1716b07f8629c1c24d10b5e02b2668a75fb54b63";
  serverPub = "ed25519:eaf45236c9cda0a5f189980351a8a5d4055dd36e02e88f9084f5a33724fe157a";
  clientPriv1 = "ed25519-priv:0a5a13da17f6a431a26f334606ad9da8f8feed62eac9d28dde2dace0865c2a13";
  clientPub1 = "ed25519:f6962a47ca48fa841d1bdcda057c7d2fb26e18c08e4a9662ea4bd2c60e85e5d";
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
        services.strata.server = {
          enable = true;
          pool = "tank";
          openFirewall = true;
          serverKeyFile = "/var/lib/strata-test/server.key";
          defaults = {
            keep = 3;
            dailies = 0;
          };
          clients.client = {
            publicKeys = [
              clientPub1
              clientPub2
            ];
            recoveryPublicKeys = [ recoveryPub ];
            allowRaw = [ "secret" ];
          };
        };
      };

    client =
      { ... }:
      {
        imports = [
          self.nixosModules.client
          zfsNode
        ];
        networking.hostId = "5e1f0002";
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
            vol.dataset = "rpool/vol";
            secret = {
              dataset = "rpool/secret";
              raw = true;
            };
            snaps = {
              dataset = "rpool/snaps";
              createSnapshots = false;
              snapshotPattern = "autosnap_*_hourly";
            };
          };
        };
      };
  };

  testScript = ''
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
        server.succeed("zfs list tank/strata/_server tank/strata/client/ds")
        assert server.succeed("zfs get -H -o value volmode tank/strata").strip() == "none"
        assert server.succeed("zfs get -H -o value canmount tank/strata").strip() == "off"
        assert server.succeed("zfs get -H -o value checksum tank/strata").strip() == "blake3"
        assert server.succeed("cat /var/lib/strata/server/server.pub").strip() == "${serverPub}"
        assert server.succeed("strata-server pubkey --server").strip() == "${serverPub}"
        perms = server.succeed("zfs allow tank/strata")
        for p in ["create", "destroy", "mount", "receive", "send", "snapshot", "hold", "release", "userprop", "readonly"]:
            assert p in perms, f"{p} not delegated: {perms}"

    client.succeed(
        "zpool create rpool /dev/vdb",
        "zfs create rpool/home",
        "zfs create rpool/snaps",
        "zfs create -V 64M rpool/vol",
        "echo strata-test-passphrase | zfs create -o encryption=on -o keyformat=passphrase -o keylocation=prompt rpool/secret",
        "echo classified > /rpool/secret/f",
        "udevadm settle",
        "dd if=/dev/urandom of=/rpool/home/a bs=1M count=20",
        "echo hello > /rpool/home/b",
        "dd if=/dev/urandom of=/dev/zvol/rpool/vol bs=1M count=16 conv=fsync",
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
        assert server.succeed(f"zfs get -H -o value strata:interval {snaps[-1]}").strip() == "3600"
        server.succeed(f"zfs hold other {snaps[0]}")
        for i in range(2):
            client.succeed(f"echo held{i} >> /rpool/home/b", "systemctl start strata-backup@home.service")
        after = server.succeed("zfs list -H -t snapshot -o name -s createtxg tank/strata/client/ds/home").split()
        assert after[0] == snaps[0] and len(after) == 4 and after[-1].endswith("-g7"), after
        server.succeed(f"zfs release other {snaps[0]}")

    with subtest("zvol source: received, but no device node on the server"):
        client.succeed("systemctl start strata-backup@vol.service")
        assert server.succeed("zfs get -H -o value type tank/strata/client/ds/vol").strip() == "volume"
        server.succeed("udevadm settle")
        server.fail("ls /dev/zvol/tank")
        server.fail("ls /dev/zd0")

    with subtest("raw send of an encrypted dataset stays encrypted on the server"):
        client.succeed("systemctl start strata-backup@secret.service")
        assert server.succeed("zfs get -H -o value encryption tank/strata/client/ds/secret").strip() != "off"
        assert server.succeed("zfs get -H -o value keystatus tank/strata/client/ds/secret").strip() == "unavailable"
        client.succeed("strata restore secret latest --target rpool/secret-restored")
        client.succeed("echo strata-test-passphrase | zfs load-key rpool/secret-restored", "zfs mount rpool/secret-restored")
        client.succeed("diff -r /rpool/secret /rpool/secret-restored")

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

    with subtest("replace refuses a busy original and keeps it under a new name"):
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

    with subtest("server status and hardened non-root stale check"):
        out = server.succeed("strata-server status")
        assert "home" in out and "ok" in out, out
        server.succeed("systemctl start strata-stale.service")
        assert server.succeed("systemctl show -p User --value strata-stale.service").strip() == "strata-zfs"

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
        assert client.succeed("systemctl show -p User --value strata-backup@home").strip() == "strata"
        assert client.succeed("systemctl show -p LoadCredential --value strata-client-net@0.service").strip() == ""

    with subtest("wrong key fails without lockout, rotation works, RestoreOnly enforced"):
        client.succeed("strata-server keygen --out /tmp/bad.key")
        out = client.fail("strata --key-file /tmp/bad.key sources 2>&1")
        assert "AuthFailed" in out, out
        # No per-client lockout: legitimate key and rotated key2 succeed immediately.
        client.succeed("strata sources")
        client.succeed("strata --key-file /etc/strata-client2.key sources")
        # Offline recoveryPublicKeys: restore succeeds, backup is Forbidden.
        client.succeed("strata --key-file /etc/strata-recovery.key restore home latest --target rpool/rec-offline")
        out = client.fail("strata --key-file /etc/strata-recovery.key backup home --spawn-net 2>&1")
        assert "Forbidden" in out, out
        # Ephemeral restore-token: restore succeeds, backup Forbidden, revoke invalidates immediately.
        tok = server.succeed("strata-server restore-token client --ttl 10m").strip()
        client.succeed(f"strata --restore-token '{tok}' restore home latest --target rpool/rec-tok")
        out = client.fail(f"strata --restore-token '{tok}' backup home --spawn-net 2>&1")
        assert "Forbidden" in out, out
        server.succeed("strata-server restore-token revoke client")
        out = client.fail(f"strata --restore-token '{tok}' sources 2>&1")
        assert "AuthFailed" in out, out
  '';
}
