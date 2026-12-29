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
  # ProtectHome, PrivateMounts, PrivateTmp) because systemd downgrades propagation to
  # MS_SLAVE in any mount namespace, hiding host ZFS/LVM/btrfs mounts and breaking
  # host unmounts and FIFREEZE.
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
}
