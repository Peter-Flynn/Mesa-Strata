self:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib)
    mkOption
    mkEnableOption
    mkIf
    types
    ;
  cfg = config.services.strata.client;
  zfsPkg = config.boot.zfs.package;
  baseZfsMod = config.boot.kernelPackages.${zfsPkg.kernelModuleAttribute};
  netSocket = "/run/strata/client-net.sock";
  openHelperSocket = "/run/strata/open.sock";
  stateDir = "/var/lib/strata-client";
  datasetSources = lib.filter (s: s.dataset != null) (lib.attrValues cfg.sources);
  hasDatasetSources = datasetSources != [ ];
  hasBlockSources = lib.any (s: s.file != null || s.device != null) (lib.attrValues cfg.sources);
  apply18861 =
    hasDatasetSources
    && cfg.patchOpenZfs18861
    && lib.versionAtLeast baseZfsMod.version "2.4.4"
    && lib.versionOlder baseZfsMod.version "2.4.5";
  serverApplies18861 =
    (config.services.strata.server.enable or false)
    && (config.services.strata.server.patchOpenZfs18861 or false);
  # zfs-allow(8) requires `mount` alongside `snapshot` and `destroy`; the strata user still
  # can't mount anything, because Linux doesn't let non-root users mount.
  delegation = "snapshot,send,bookmark,hold,release,destroy,mount";

  clientJson = pkgs.writeText "strata-client.json" (
    builtins.toJSON (
      lib.filterAttrs (_: v: v != null) {
        inherit (cfg)
          server
          serverPublicKey
          name
          keyFile
          compression
          ;
        inherit netSocket stateDir;
        openHelperSocket = if hasBlockSources then openHelperSocket else null;
        sources = lib.mapAttrs (
          _: s:
          lib.filterAttrs (_: v: v != null) {
            inherit (s)
              dataset
              file
              device
              interval
              randomizedDelaySec
              staleAfter
              createSnapshots
              snapshotPattern
              raw
              ;
          }
        ) cfg.sources;
      }
    )
  );

  inherit (import ./hardening.nix) hardening rootHardening;

  sourceModule = {
    options = {
      dataset = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "rpool/home";
        description = "ZFS filesystem or volume to back up.";
      };
      file = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "/vms/win11.img";
        description = "Absolute path to a regular file to back up as a block source.";
      };
      device = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "/dev/disk/by-partlabel/ESP";
        description = "Absolute path to a raw block device to back up as a block source.";
      };
      interval = mkOption {
        type = types.str;
        default = "daily";
        description = "systemd OnCalendar expression.";
      };
      createSnapshots = mkOption {
        type = types.bool;
        default = true;
      };
      snapshotPattern = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "autosnap_*_hourly";
      };
      raw = mkOption {
        type = types.bool;
        default = false;
        description = "Send a natively encrypted dataset raw (zfs send -w).";
      };
      randomizedDelaySec = mkOption {
        type = types.either types.ints.unsigned types.str;
        default = "5min";
        description = "Timer jitter (duration string like \"5min\" or seconds), also added to the interval reported for staleness checks.";
      };
      staleAfter = mkOption {
        type = types.nullOr (types.either types.ints.positive types.str);
        default = null;
        example = "12h";
        description = "Optional override for the staleness threshold reported to the server (duration string like \"12h\" or seconds).";
      };
    };
  };
in
{
  options.services.strata.client = {
    enable = mkEnableOption "the Strata backup client";
    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.strata;
    };
    server = mkOption {
      type = types.str;
      example = "backup.lan:7420";
    };
    serverPublicKey = mkOption {
      type = types.str;
      example = "ed25519:...";
      description = "Pinned server Ed25519 public key (from /var/lib/strata/server/server.pub).";
    };
    name = mkOption {
      type = types.str;
      example = "nas2";
    };
    keyFile = mkOption {
      type = types.str;
      example = "/run/secrets/strata-nas2.key";
      description = "Path to this client's Ed25519 private key (loaded only by the ZFS half, never the network half).";
    };
    compression = mkOption {
      type = types.enum [
        "off"
        "fast"
        "wan"
      ];
      default = "fast";
      description = "Wire compression profile: off, fast (zstd-1, LAN/10 GbE), or wan (zstd-3).";
    };
    sources = mkOption {
      type = types.attrsOf (types.submodule sourceModule);
      default = { };
    };
    patchOpenZfs18861 = mkOption {
      type = types.bool;
      default = true;
      description = "Patch the OpenZFS kernel module with upstream PR #18861 (receive_spill OOB fix, commit 1ff8fc14aa) when dataset sources are configured on OpenZFS 2.4.4 (< 2.4.5).";
    };
    nice = mkOption {
      type = types.ints.between (-20) 19;
      default = 10;
    };
    ioSchedulingPriority = mkOption {
      type = types.ints.between 0 7;
      default = 7;
    };
  };

  config = mkIf cfg.enable {
    assertions =
      lib.optional hasDatasetSources {
        assertion = lib.versionAtLeast zfsPkg.version "2.4.4";
        message = "services.strata.client dataset sources need OpenZFS 2.4.4 or newer (CVE-2026-79619); boot.zfs.package is ${zfsPkg.version}.";
      }
      ++ lib.concatLists (
        lib.mapAttrsToList (
          n: s:
          let
            targetCount =
              (if s.dataset != null then 1 else 0)
              + (if s.file != null then 1 else 0)
              + (if s.device != null then 1 else 0);
            isBlock = s.file != null || s.device != null;
          in
          [
            {
              assertion = targetCount == 1;
              message = "services.strata.client.sources.${n}: must set exactly one of dataset, file, or device.";
            }
            {
              assertion = s.file == null || lib.hasPrefix "/" s.file;
              message = "services.strata.client.sources.${n}: file must be an absolute path.";
            }
            {
              assertion = s.device == null || lib.hasPrefix "/" s.device;
              message = "services.strata.client.sources.${n}: device must be an absolute path.";
            }
            {
              assertion = isBlock || s.createSnapshots || (s.snapshotPattern != null && s.snapshotPattern != "");
              message = "services.strata.client.sources.${n}: createSnapshots = false needs a non-empty snapshotPattern.";
            }
            {
              assertion = isBlock || !s.createSnapshots || s.snapshotPattern == null;
              message = "services.strata.client.sources.${n}: snapshotPattern cannot be set when createSnapshots = true.";
            }
            {
              assertion = !isBlock || !s.raw;
              message = "services.strata.client.sources.${n}: raw = true is only valid for dataset sources.";
            }
            {
              assertion = !isBlock || s.createSnapshots;
              message = "services.strata.client.sources.${n}: createSnapshots = false is only valid for dataset sources.";
            }
            {
              assertion = !isBlock || s.snapshotPattern == null;
              message = "services.strata.client.sources.${n}: snapshotPattern is only valid for dataset sources.";
            }
          ]
        ) cfg.sources
      );

    # Defer boot.zfs.modulePackage to services.strata.server only when the server module
    # also applies PR #18861 so co-enabled hosts cannot hit a mkDefault derivation conflict
    # while server.patchOpenZfs18861 = false + client.patchOpenZfs18861 = true still patches zfs.ko.
    boot.zfs.modulePackage = mkIf (apply18861 && !serverApplies18861) (
      lib.mkDefault (
        baseZfsMod.overrideAttrs (old: {
          patches = (old.patches or [ ]) ++ [ ./patches/openzfs-18861-receive-spill-oob.patch ];
        })
      )
    );

    environment.etc."strata/client.json".source = clientJson;
    environment.systemPackages = [ cfg.package ];

    users.users.strata = {
      isSystemUser = true;
      group = "strata";
    };
    users.groups.strata = { };

    systemd.services.strata-client-init = mkIf hasDatasetSources {
      description = "Strata client delegation";
      wantedBy = [ "multi-user.target" ];
      requires = [ "zfs-import.target" ];
      after = [ "zfs-import.target" ];
      path = [ zfsPkg ];
      restartTriggers = [ clientJson ];
      serviceConfig = rootHardening // {
        Type = "oneshot";
        RemainAfterExit = true;
      };
      script = lib.concatMapStringsSep "\n" (
        s: "zfs allow -u strata ${delegation} ${lib.escapeShellArg s.dataset}"
      ) datasetSources;
    };

    systemd.sockets.strata-open = mkIf hasBlockSources {
      description = "Strata client root opener helper socket";
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        ListenSequentialPacket = openHelperSocket;
        SocketUser = "root";
        SocketGroup = "strata";
        SocketMode = "0660";
        DirectoryMode = "0755";
      };
    };

    systemd.services.strata-open = mkIf hasBlockSources {
      description = "Strata client root opener helper for file and block-device sources";
      requires = [ "strata-open.socket" ];
      after = [ "strata-open.socket" ];
      path = [
        zfsPkg
        pkgs.util-linux
        pkgs.lvm2
        pkgs.btrfs-progs
      ];
      serviceConfig = rootHardening // {
        ExecStart = "${cfg.package}/bin/strata-open --config /etc/strata/client.json --client-user strata";
        RuntimeDirectory = "strata-open";
        RuntimeDirectoryMode = "0700";
        RuntimeDirectoryPreserve = "yes";
        Restart = "on-failure";
      };
    };

    systemd.sockets.strata-client-net = {
      description = "Strata client network half";
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        ListenSequentialPacket = netSocket;
        Accept = true;
        SocketUser = "strata";
        SocketMode = "0600";
        DirectoryMode = "0755";
      };
    };

    systemd.services."strata-client-net@" = {
      description = "Strata client network half (one backup, zero keys)";
      serviceConfig = hardening // {
        ExecStart = "${cfg.package}/bin/strata --config /etc/strata/client.json net";
        DynamicUser = true;
        PrivateDevices = true;
        Nice = cfg.nice;
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ];
      };
    };

    systemd.services."strata-backup@" = {
      description = "Strata backup of %i";
      requires = [
        "strata-client-net.socket"
      ]
      ++ lib.optionals hasDatasetSources [ "strata-client-init.service" ];
      after =
        [
          "network-online.target"
          "strata-client-net.socket"
        ]
        ++ lib.optionals hasDatasetSources [ "strata-client-init.service" ]
        ++ lib.optionals hasBlockSources [ "strata-open.socket" ];
      wants = [ "network-online.target" ] ++ lib.optionals hasBlockSources [ "strata-open.socket" ];
      path = [ config.systemd.package ] ++ lib.optional hasDatasetSources zfsPkg;
      serviceConfig = hardening // {
        Type = "oneshot";
        ExecStart = "${cfg.package}/bin/strata --config /etc/strata/client.json backup %i";
        User = "strata";
        Group = "strata";
        StateDirectory = "strata-client";
        StateDirectoryMode = "0700";
        LoadCredential = [ "key:${cfg.keyFile}" ];
        Nice = cfg.nice;
        IOSchedulingClass = "best-effort";
        IOSchedulingPriority = cfg.ioSchedulingPriority;
        DeviceAllow = lib.optional hasDatasetSources "/dev/zfs rw";
        DevicePolicy = "closed";
        RestrictAddressFamilies = [ "AF_UNIX" ];
        IPAddressDeny = "any";
      };
    };

    systemd.timers = lib.mapAttrs' (
      name: s:
      lib.nameValuePair "strata-backup@${name}" {
        wantedBy = [ "timers.target" ];
        timerConfig = {
          OnCalendar = s.interval;
          Persistent = true;
          RandomizedDelaySec = toString s.randomizedDelaySec;
        };
      }
    ) cfg.sources;
  };
}
