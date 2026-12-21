{ pkgs, craneLib, root ? ./.., extra ? { } }:
let
  src = pkgs.lib.cleanSourceWith {
    src = root;
    filter = path: type:
      (craneLib.filterCargoSources path type)
      || pkgs.lib.hasSuffix ".sql" path
      || pkgs.lib.hasSuffix ".toml" path;
  };
  cargoVendorDir = craneLib.vendorCargoDeps {
    inherit src;
    overrideVendorGitCheckout =
      ps: drv:
      let
        isRustfsGateway = pkgs.lib.any (
          p:
          pkgs.lib.hasPrefix "rustfs-gateway" (p.name or "")
          || pkgs.lib.hasInfix "rustfs/gateway" (p.source or "")
        ) ps;
      in
      if isRustfsGateway then
        drv.overrideAttrs (old: {
          preInstall = (old.preInstall or "") + ''
            rm -rf rdma vendor
          '';
          postInstall = (old.postInstall or "") + ''
            if [ -d generated ]; then
              cp -r generated "$out/generated"
              find "$out" -maxdepth 5 -name '*.rs' -exec sed -i \
                -e 's|"../../../generated/|"../../generated/|g' \
                -e 's|"../../../../generated/|"../../../generated/|g' \
                {} +
            fi
          '';
        })
      else
        drv;
  };
  nativeBuildInputs = [
    pkgs.buildPackages.pkg-config
    pkgs.buildPackages.cmake
    pkgs.installShellFiles
  ];
  buildInputs = [ ];
  common = {
    inherit src cargoVendorDir nativeBuildInputs buildInputs;
    pname = "silo";
    version = (builtins.fromTOML (builtins.readFile (root + "/Cargo.toml"))).package.version;
    strictDeps = true;
    installCargoArtifactsMode = "use-zstd";
  } // extra;
  cargoArtifacts = craneLib.buildDepsOnly common;
in {
  package = craneLib.buildPackage (common // {
    inherit cargoArtifacts;
    doCheck = false;
    postInstall = pkgs.lib.optionalString (pkgs.stdenv.hostPlatform == pkgs.stdenv.buildPlatform) ''
      installShellCompletion --cmd silo \
        --bash <($out/bin/silo system completions bash) \
        --zsh <($out/bin/silo system completions zsh) \
        --fish <($out/bin/silo system completions fish)
    '';
    meta.mainProgram = "silo";
  });
}
