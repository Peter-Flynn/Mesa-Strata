{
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

  # Host-mount-namespace hardening for root helpers (strata-init, strata-mountd,
  # strata-client-init, strata-open). Omit mount-namespace directives (ProtectSystem,
  # ProtectHome, PrivateMounts, PrivateTmp) and PrivateNetwork=true (which implicitly
  # enters a private MS_SLAVE mount namespace in systemd), otherwise host ZFS/LVM/btrfs
  # mounts fail to propagate to PID 1 and host unmounts / FIFREEZE break.
  rootHardening = {
    RestrictAddressFamilies = [ "AF_UNIX" ];
    IPAddressDeny = "any";
    NoNewPrivileges = true;
    MemoryDenyWriteExecute = true;
    SystemCallArchitectures = "native";
    RestrictNamespaces = true;
    LockPersonality = true;
    RestrictRealtime = true;
  };
}
