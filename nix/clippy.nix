{
  lib,
  rustPlatform,
  clippy,
  cmake,
  zfs,
}:
let
  manifest = lib.importTOML ../Cargo.toml;
in
rustPlatform.buildRustPackage {
  pname = "strata-clippy";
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
    clippy
    cmake
  ];
  dontUseCmakeConfigure = true;
  # Keep vendored zstd-sys / aws-lc-sys from switching to pkg-config/system libs offline.
  dontCargoUseSystemLibs = true;
  buildInputs = [ zfs ];
  buildPhase = ''
    runHook preBuild
    cargo clippy --offline --workspace --all-targets -- -D warnings
    cargo clippy --offline --workspace --all-targets --features strata-zfs/lzc,strata-zfsd/lzc,strata-client/lzc -- -D warnings
    runHook postBuild
  '';
  doCheck = false;
  installPhase = "touch $out";
}
