self:
{
  config,
  lib,
  pkgs,
  utils,
  ...
}:
let
  inherit (lib)
    mkOption
    mkEnableOption
    mkIf
    types
    ;
  cfg = config.services.strata.server;
  zfsPkg = config.boot.zfs.package;
  baseZfsMod = config.boot.kernelPackages.${zfsPkg.kernelModuleAttribute};
  apply18861 =
    cfg.patchOpenZfs18861
    && lib.versionAtLeast baseZfsMod.version "2.4.4"
    && lib.versionOlder baseZfsMod.version "2.4.5";
  port = lib.toInt (lib.last (lib.splitString ":" cfg.listen));
  mountdSocket = "/run/strata/mountd.sock";

  serverJson = pkgs.writeText "strata-server.json" (
    builtins.toJSON (
      lib.filterAttrs (_: v: v != null) {
        inherit (cfg)
          pool
          maxSessions
          defaults
          quota
          serverKeyFile
          ;
        inherit mountdSocket;
        clients = lib.mapAttrs (
          _: c:
          lib.filterAttrs (_: v: v != null) {
            inherit (c)
              publicKeys
              recoveryPublicKeys
              quota
              keep
              dailies
              allowRaw
              ;
            blockSources = lib.mapAttrs (
              _: b:
              lib.filterAttrs (_: v: v != null) {
                inherit (b)
                  recordsize
                  dedup
                  ;
              }
            ) c.blockSources;
          }
        ) cfg.clients;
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
    LockPersonality = true;
    RestrictRealtime = true;
    RestrictSUIDSGID = true;
  };

  # Host-mount-namespace hardening for root helpers (strata-init, strata-mountd).
  # Omit mount-namespace directives (ProtectSystem, ProtectHome, PrivateMounts, PrivateTmp)
  # because systemd downgrades propagation to MS_SLAVE in any mount namespace, which would
  # hide ZFS mounts (`zfs mount` / `mount(2)`) from the host namespace and break host tools / `forget` unmounts.
  rootHardening = {
    PrivateNetwork = true;
    RestrictAddressFamilies = [ "AF_UNIX" ];
    NoNewPrivileges = true;
    MemoryDenyWriteExecute = true;
    SystemCallArchitectures = "native";
    RestrictNamespaces = true;
    LockPersonality = true;
    RestrictRealtime = true;
  };

  blockSourceModule = {
    options = {
      recordsize = mkOption {
        type = types.nullOr (
          types.enum [
            65536
            131072
          ]
        );
        default = null;
        description = "ZFS recordsize in bytes for this block source dataset (65536 default, or 131072 for wide RAIDZ2/3).";
      };
      dedup = mkOption {
        type = types.bool;
        default = false;
        description = "Opt into ZFS deduplication on this block source dataset.";
      };
    };
  };

  clientModule = {
    options = {
      publicKeys = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "ed25519:..." ];
        description = "Client Ed25519 public keys with ReadWrite backup/restore access (supports [ old new ] rotation).";
      };
      recoveryPublicKeys = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "ed25519:..." ];
        description = "Offline Ed25519 public keys restricted to Role::RestoreOnly.";
      };
      quota = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "4T";
      };
      keep = mkOption {
        type = types.nullOr types.ints.positive;
        default = null;
      };
      dailies = mkOption {
        type = types.nullOr types.ints.unsigned;
        default = null;
      };
      allowRaw = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "secret" ];
        description = "Source names permitted to send raw encrypted ZFS streams (`zfs send -w`).";
      };
      blockSources = mkOption {
        type = types.attrsOf (types.submodule blockSourceModule);
        default = { };
        description = "Per-block-source ZFS dataset overrides (recordsize, dedup).";
      };
    };
  };
in
{
  options.services.strata.server = {
    enable = mkEnableOption "the Strata backup server";
    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.strata;
    };
    pool = mkOption {
      type = types.str;
      example = "tank";
    };
    listen = mkOption {
      type = types.str;
      default = "0.0.0.0:7420";
    };
    serverKeyFile = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Optional path to the server Ed25519 private key (defaults to /var/lib/strata/server/server.key).";
    };
    maxSessions = mkOption {
      type = types.ints.positive;
      default = 4;
    };
    defaults = {
      keep = mkOption {
        type = types.ints.positive;
        default = 30;
      };
      dailies = mkOption {
        type = types.ints.unsigned;
        default = 14;
      };
    };
    quota = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Overall quota on <pool>/strata.";
    };
    clients = mkOption {
      type = types.attrsOf (types.submodule clientModule);
      default = { };
    };
    openFirewall = mkOption {
      type = types.bool;
      default = false;
    };
    bbr = mkEnableOption "BBR congestion control with the fq qdisc for WAN clients (changes host-wide settings)";
    patchOpenZfs18861 = mkOption {
      type = types.bool;
      default = true;
      description = "Patch the OpenZFS kernel module with upstream PR #18861 (receive_spill OOB fix, commit 1ff8fc14aa) when running OpenZFS 2.4.4 (< 2.4.5).";
    };
    staleCheck = {
      onCalendar = mkOption {
        type = types.str;
        default = "hourly";
      };
      textfile = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "/var/lib/prometheus-node-exporter-text-files/strata.prom";
        description = "Absolute path where strata-stale.service (running as strata-zfs) writes node_exporter textfile metrics.";
      };
    };
    scrubReport = {
      onCalendar = mkOption {
        type = types.str;
        default = "daily";
        description = "Systemd calendar schedule for strata-scrub-report.timer.";
      };
      maxScrubAge = mkOption {
        type = types.str;
        default = "35d";
        description = "Maximum allowed age since the last completed pool scrub before alerting.";
      };
      verify = mkOption {
        type = types.enum [
          "none"
          "manifests"
          "data"
        ];
        default = "manifests";
        description = "RO snapshot verification mode for block and disk head snapshots: none, manifests (L0/L1 + layout.json), or data (full data hash check).";
      };
      textfile = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "/var/lib/prometheus-node-exporter-text-files/strata-scrub.prom";
        description = "Absolute path where strata-scrub-report.service (running as strata-zfs) writes node_exporter textfile metrics.";
      };
    };
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = lib.versionAtLeast zfsPkg.version "2.4.4";
        message = "services.strata.server needs OpenZFS 2.4.4 or newer (CVE-2026-79619); boot.zfs.package is ${zfsPkg.version}.";
      }
      {
        assertion =
          cfg.staleCheck.textfile == null
          || (lib.hasPrefix "/" cfg.staleCheck.textfile && builtins.dirOf cfg.staleCheck.textfile != "/");
        message = "services.strata.server.staleCheck.textfile must be an absolute path inside a subdirectory (not directly under /).";
      }
      {
        assertion =
          cfg.scrubReport.textfile == null
          || (lib.hasPrefix "/" cfg.scrubReport.textfile && builtins.dirOf cfg.scrubReport.textfile != "/");
        message = "services.strata.server.scrubReport.textfile must be an absolute path inside a subdirectory (not directly under /).";
      }
      {
        assertion =
          cfg.scrubReport.textfile == null
          || cfg.staleCheck.textfile == null
          || cfg.scrubReport.textfile != cfg.staleCheck.textfile;
        message = "services.strata.server.scrubReport.textfile must be distinct from services.strata.server.staleCheck.textfile.";
      }
    ]
    ++ lib.mapAttrsToList (n: c: {
      assertion = c.publicKeys != [ ] || c.recoveryPublicKeys != [ ];
      message = "services.strata.server.clients.${n} needs at least one publicKeys or recoveryPublicKeys entry.";
    }) cfg.clients;

    # Patch boot.zfs.modulePackage (zfs.ko) rather than boot.zfs.package so the kernel
    # receive_spill path gets PR #18861 without recursing on config.boot.zfs.package.
    boot.zfs.modulePackage = mkIf apply18861 (
      lib.mkDefault (
        baseZfsMod.overrideAttrs (old: {
          patches = (old.patches or [ ]) ++ [ ./patches/openzfs-18861-receive-spill-oob.patch ];
        })
      )
    );

    environment.etc."strata/server.json".source = serverJson;
    environment.systemPackages = [ cfg.package ];

    users.users.strata-zfs = {
      isSystemUser = true;
      group = "strata-zfs";
    };
    users.groups.strata-zfs = { };
    users.groups.strata-net = { };

    systemd.services.strata-init = {
      description = "Strata dataset tree, server keypair, and delegation";
      wantedBy = [ "multi-user.target" ];
      requires = [ "zfs-import.target" ];
      after = [
        "zfs-import.target"
        "zfs-mount.service"
      ];
      before = [ "strata-zfsd.service" ];
      restartTriggers = [ serverJson ];
      path = [ zfsPkg ];
      serviceConfig = rootHardening // {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${cfg.package}/bin/strata-init --config /etc/strata/server.json";
      };
    };

    systemd.sockets.strata-zfsd = {
      description = "Strata zfsd data socket";
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        FileDescriptorName = "zfsd";
        ListenSequentialPacket = "/run/strata/zfsd.sock";
        SocketUser = "strata-zfs";
        SocketGroup = "strata-net";
        SocketMode = "0660";
        DirectoryMode = "0755";
      };
    };

    systemd.sockets.strata-admin = {
      description = "Strata zfsd admin socket";
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        FileDescriptorName = "admin";
        ListenSequentialPacket = "/run/strata/admin.sock";
        Service = "strata-zfsd.service";
        SocketUser = "strata-zfs";
        SocketGroup = "strata-zfs";
        SocketMode = "0600";
        DirectoryMode = "0755";
      };
    };

    systemd.sockets.strata-mountd = {
      description = "Strata ZFS mount helper socket";
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        ListenSequentialPacket = mountdSocket;
        SocketUser = "root";
        SocketGroup = "strata-zfs";
        SocketMode = "0660";
        DirectoryMode = "0755";
      };
    };

    systemd.services.strata-mountd = {
      description = "Strata ZFS mount helper for block datasets and RO snapshot clones";
      requires = [ "strata-mountd.socket" ];
      after = [
        "strata-mountd.socket"
        "zfs-import.target"
      ];
      path = [ zfsPkg ];
      serviceConfig = rootHardening // {
        ExecStart = utils.escapeSystemdExecArgs [
          "${cfg.package}/bin/strata-mountd"
          "--pool"
          cfg.pool
          "--zfs-user"
          "strata-zfs"
        ];
        RuntimeDirectory = "strata-mountd";
        RuntimeDirectoryMode = "0700";
        RuntimeDirectoryPreserve = "yes";
        Restart = "on-failure";
      };
    };

    systemd.services.strata-zfsd = {
      description = "Strata ZFS helper and Ed25519 key custodian";
      requires = [
        "strata-init.service"
        "strata-zfsd.socket"
        "strata-admin.socket"
        "strata-mountd.socket"
      ];
      after = [
        "strata-init.service"
        "strata-zfsd.socket"
        "strata-admin.socket"
        "strata-mountd.socket"
      ];
      restartTriggers = [ serverJson ];
      path = [ zfsPkg ];
      serviceConfig = hardening // {
        ExecStart = "${cfg.package}/bin/strata-zfsd --config /etc/strata/server.json";
        User = "strata-zfs";
        Group = "strata-zfs";
        DeviceAllow = [ "/dev/zfs rw" ];
        DevicePolicy = "closed";
        RestrictAddressFamilies = [ "AF_UNIX" ];
        # Systemd defaults soft RLIMIT_NOFILE to 1024; concurrent IPC + cached RO clones can exceed it.
        LimitNOFILE = 16384;
        Restart = "on-failure";
      };
    };

    systemd.sockets.strata-netd = {
      description = "Strata TCP listener";
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        ListenStream = cfg.listen;
        Accept = false;
      };
    };

    systemd.services.strata-netd = {
      description = "Strata network front-door acceptor and isolated connection workers";
      requires = [
        "strata-netd.socket"
        "strata-zfsd.socket"
      ];
      after = [
        "strata-netd.socket"
        "strata-zfsd.socket"
      ];
      serviceConfig = hardening // {
        ExecStart = "${cfg.package}/bin/strata-netd --zfsd-socket /run/strata/zfsd.sock";
        DynamicUser = true;
        SupplementaryGroups = [ "strata-net" ];
        PrivateDevices = true;
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ];
        Restart = "on-failure";
      };
    };

    systemd.services.strata-stale = {
      description = "Strata staleness check";
      requires = [
        "zfs-import.target"
        "strata-init.service"
      ];
      after = [
        "zfs-import.target"
        "strata-init.service"
      ];
      path = [ zfsPkg ];
      serviceConfig = hardening // {
        Type = "oneshot";
        User = "strata-zfs";
        Group = "strata-zfs";
        DeviceAllow = [ "/dev/zfs rw" ];
        DevicePolicy = "closed";
        RestrictAddressFamilies = [ "AF_UNIX" ];
        ReadWritePaths = lib.optional (cfg.staleCheck.textfile != null) (
          builtins.dirOf cfg.staleCheck.textfile
        );
        ExecStart = utils.escapeSystemdExecArgs (
          [
            "${cfg.package}/bin/strata-server"
            "--config"
            "/etc/strata/server.json"
            "check-stale"
          ]
          ++ lib.optionals (cfg.staleCheck.textfile != null) [
            "--textfile"
            cfg.staleCheck.textfile
          ]
        );
      };
    };
    systemd.timers.strata-stale = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = cfg.staleCheck.onCalendar;
        Persistent = true;
      };
    };

    systemd.services.strata-scrub-report = {
      description = "Strata pool scrub health and RO manifest verification";
      requires =
        [
          "zfs-import.target"
          "strata-init.service"
        ]
        ++ lib.optionals (cfg.scrubReport.verify != "none") [
          "strata-mountd.socket"
        ];
      after =
        [
          "zfs-import.target"
          "strata-init.service"
        ]
        ++ lib.optionals (cfg.scrubReport.verify != "none") [
          "strata-mountd.socket"
        ];
      path = [ zfsPkg ];
      serviceConfig = hardening // {
        Type = "oneshot";
        User = "strata-zfs";
        Group = "strata-zfs";
        Nice = 10;
        IOSchedulingPriority = 7;
        DeviceAllow = [ "/dev/zfs rw" ];
        DevicePolicy = "closed";
        RestrictAddressFamilies = [ "AF_UNIX" ];
        ReadWritePaths = lib.optional (cfg.scrubReport.textfile != null) (
          builtins.dirOf cfg.scrubReport.textfile
        );
        ExecStart = utils.escapeSystemdExecArgs (
          [
            "${cfg.package}/bin/strata-server"
            "--config"
            "/etc/strata/server.json"
            "scrub-report"
            "--max-scrub-age"
            cfg.scrubReport.maxScrubAge
          ]
          ++ lib.optional (cfg.scrubReport.verify == "manifests") "--verify-manifests"
          ++ lib.optional (cfg.scrubReport.verify == "data") "--verify-data"
          ++ lib.optionals (cfg.scrubReport.textfile != null) [
            "--textfile"
            cfg.scrubReport.textfile
          ]
        );
      };
    };
    systemd.timers.strata-scrub-report = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = cfg.scrubReport.onCalendar;
        Persistent = true;
      };
    };

    networking.firewall.allowedTCPPorts = lib.optional cfg.openFirewall port;

    boot.kernelModules = lib.optional cfg.bbr "tcp_bbr";
    boot.kernel.sysctl = lib.mkIf cfg.bbr {
      "net.ipv4.tcp_congestion_control" = "bbr";
      "net.core.default_qdisc" = "fq";
    };
  };
}
