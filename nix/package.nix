{
  lib,
  rustPlatform,
  cmake,
  pkg-config,
  zfs,
  zstd,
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

  nativeBuildInputs = [
    cmake
    pkg-config
  ];
  dontUseCmakeConfigure = true;
  # libzfs_core and libnvpair for the `lzc` feature.
  buildInputs = [
    zfs
    zstd
  ];

  cargoBuildFlags = [
    "-p"
    "strata-zfsd"
    "-p"
    "strata-netd"
    "-p"
    "strata-client"
    "-p"
    "strata-zstream"
  ];
  buildFeatures = [
    "strata-zfsd/lzc"
    "strata-client/lzc"
  ];
  # The tests run against the fake ZFS, so they need neither libzfs_core nor a pool.
  checkFeatures = [ ];
  cargoTestFlags = [ "--workspace" ];

  postInstall = ''
    for bin in strata strata-init strata-mountd strata-netd strata-open strata-server strata-zfsd strata-zvalidate; do
      test -x "$out/bin/$bin"
    done
  '';

  meta = {
    description = "Block-level backups to a NixOS/ZFS server";
    license = lib.licenses.cc0;
    mainProgram = "strata";
    platforms = lib.platforms.linux;
  };
}
