{
  lib,
  rustPlatform,
  cmake,
  zfs,
}:
let
  manifest = lib.importTOML ../Cargo.toml;
in
rustPlatform.buildRustPackage {
  pname = "strata";
  inherit (manifest.workspace.package) version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../crates
    ];
  };
  cargoLock.lockFile = ../Cargo.lock;

  nativeBuildInputs = [ cmake ];
  dontUseCmakeConfigure = true;
  # Keep vendored zstd-sys / aws-lc-sys from switching to pkg-config/system libs offline.
  dontCargoUseSystemLibs = true;
  # libzfs_core and libnvpair for the `lzc` feature.
  buildInputs = [ zfs ];

  cargoBuildFlags = [
    "-p"
    "strata-zfsd"
    "-p"
    "strata-netd"
    "-p"
    "strata-client"
    "-p"
    "strata-zstream"
    "-p"
    "strata-restore"
  ];
  buildFeatures = [
    "strata-zfsd/lzc"
    "strata-client/lzc"
  ];
  # Run tests in debug profile so strata-e2e's fault-injection feature and lzc-free
  # checkFeatures never overwrite release artifacts before installPhase.
  checkType = "debug";
  checkFeatures = [ ];
  cargoTestFlags = [ "--workspace" ];

  postInstall = ''
    for bin in strata strata-init strata-mountd strata-netd strata-open strata-restore strata-server strata-zfsd strata-zvalidate; do
      test -x "$out/bin/$bin"
      ! grep -qa STRATA_FAULT "$out/bin/$bin"
    done
    readelf -d "$out/bin/strata-zfsd" | grep -q libzfs_core
    readelf -d "$out/bin/strata-server" | grep -q libzfs_core
    readelf -d "$out/bin/strata" | grep -q libzfs_core
  '';

  meta = {
    description = "Block-level backups to a NixOS/ZFS server";
    license = lib.licenses.cc0;
    mainProgram = "strata";
    platforms = lib.platforms.linux;
  };
}
