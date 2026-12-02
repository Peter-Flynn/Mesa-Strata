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
  netSocket = "/run/strata/client-net.sock";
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
        inherit netSocket;
        sources = lib.mapAttrs (
          _: s:
          lib.filterAttrs (_: v: v != null) {
            inherit (s)
              dataset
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

  hardening = {
    ProtectSystem = "strict";
    ProtectHome = true;
    PrivateTmp = true;
    NoNewPrivileges = true;
    CapabilityBoundingSet = "";
    SystemCallFilter = [ "@system-service" ];
    SystemCallArchitectures = "native";
    MemoryDenyWriteExecute = true;
    ProtectKernelTunables = true;
    ProtectKernelModules = true;
    ProtectKernelLogs = true;
    RestrictNamespaces = true;
  };

  sourceModule = {
    options = {
      dataset = mkOption {
        type = types.str;
        example = "rpool/home";
        description = "ZFS filesystem or volume to back up.";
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
    nice = mkOption {
      type = types.int;
      default = 10;
    };
    ioSchedulingPriority = mkOption {
      type = types.ints.between 0 7;
      default = 7;
    };
  };

  config = mkIf cfg.enable {
    assertions = lib.concatLists (
      lib.mapAttrsToList (n: s: [
        {
          assertion = s.createSnapshots || (s.snapshotPattern != null && s.snapshotPattern != "");
          message = "services.strata.client.sources.${n}: createSnapshots = false needs a non-empty snapshotPattern.";
        }
        {
          assertion = !s.createSnapshots || s.snapshotPattern == null;
          message = "services.strata.client.sources.${n}: snapshotPattern cannot be set when createSnapshots = true.";
        }
      ]) cfg.sources
    );

    environment.etc."strata/client.json".source = clientJson;
    environment.systemPackages = [ cfg.package ];

    users.users.strata = {
      isSystemUser = true;
      group = "strata";
    };
    users.groups.strata = { };

    systemd.services.strata-client-init = {
      description = "Strata client delegation";
      wantedBy = [ "multi-user.target" ];
      requires = [ "zfs-import.target" ];
      after = [ "zfs-import.target" ];
      path = [ zfsPkg ];
      restartTriggers = [ clientJson ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
      script = lib.concatMapStringsSep "\n" (
        s: "zfs allow -u strata ${delegation} ${lib.escapeShellArg s.dataset}"
      ) (lib.attrValues cfg.sources);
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
      restartTriggers = [ clientJson ];
      serviceConfig = hardening // {
        ExecStart = "${cfg.package}/bin/strata --config /etc/strata/client.json net";
        DynamicUser = true;
        PrivateDevices = true;
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ];
      };
    };

    systemd.services."strata-backup@" = {
      description = "Strata backup of %i";
      requires = [ "strata-client-init.service" ];
      after = [
        "strata-client-init.service"
        "network-online.target"
      ];
      wants = [ "network-online.target" ];
      path = [
        zfsPkg
        config.systemd.package
      ];
      serviceConfig = hardening // {
        Type = "oneshot";
        ExecStart = "${cfg.package}/bin/strata --config /etc/strata/client.json backup %i";
        User = "strata";
        Group = "strata";
        LoadCredential = [ "key:${cfg.keyFile}" ];
        Nice = cfg.nice;
        IOSchedulingClass = "best-effort";
        IOSchedulingPriority = cfg.ioSchedulingPriority;
        DeviceAllow = [ "/dev/zfs rw" ];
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
