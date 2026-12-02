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
  cfg = config.services.strata.server;
  zfsPkg = config.boot.zfs.package;
  port = lib.toInt (lib.last (lib.splitString ":" cfg.listen));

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
    staleCheck = {
      onCalendar = mkOption {
        type = types.str;
        default = "hourly";
      };
      textfile = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "/var/lib/prometheus-node-exporter-text-files/strata.prom";
        description = "Where to write node_exporter textfile metrics.";
      };
    };
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = lib.versionAtLeast zfsPkg.version "2.4.4";
        message = "services.strata.server needs OpenZFS 2.4.4 or newer (CVE-2026-79619); boot.zfs.package is ${zfsPkg.version}.";
      }
    ]
    ++ lib.mapAttrsToList (n: c: {
      assertion = c.publicKeys != [ ] || c.recoveryPublicKeys != [ ];
      message = "services.strata.server.clients.${n} needs at least one publicKeys or recoveryPublicKeys entry.";
    }) cfg.clients;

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
      serviceConfig = {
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

    systemd.services.strata-zfsd = {
      description = "Strata ZFS helper and Ed25519 key custodian";
      requires = [
        "strata-init.service"
        "strata-zfsd.socket"
        "strata-admin.socket"
      ];
      after = [
        "strata-init.service"
        "strata-zfsd.socket"
        "strata-admin.socket"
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
        ReadWritePaths = [
          "-/var/lib/strata/blk"
          "-/var/lib/strata/server"
        ];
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
      requires = [ "strata-netd.socket" ];
      after = [ "strata-netd.socket" ];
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
      path = [ zfsPkg ];
      serviceConfig = hardening // {
        Type = "oneshot";
        User = "strata-zfs";
        Group = "strata-zfs";
        DeviceAllow = [ "/dev/zfs rw" ];
        DevicePolicy = "closed";
        RestrictAddressFamilies = [ "AF_UNIX" ];
        ReadWritePaths = lib.optional (cfg.staleCheck.textfile != null) (builtins.dirOf cfg.staleCheck.textfile);
        ExecStart =
          "${cfg.package}/bin/strata-server --config /etc/strata/server.json check-stale"
          + lib.optionalString (cfg.staleCheck.textfile != null) " --textfile ${cfg.staleCheck.textfile}";
      };
    };
    systemd.timers.strata-stale = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = cfg.staleCheck.onCalendar;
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
