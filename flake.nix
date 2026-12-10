{
  description = "silo: Servworks S3-compatible object storage server and CLI";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    crane.url = "github:ipetkov/crane";
  };

  outputs = { self, nixpkgs, crane }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      buildFor = pkgs: import ./nix/crane.nix { inherit pkgs; craneLib = crane.mkLib pkgs; root = ./.; };
    in {
      packages = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          native = buildFor pkgs;
        in {
          default = native.package;
          silo = native.package;
        });

      checks = forAllSystems (system: {
        silo = self.packages.${system}.silo;
      });

      nixosModules.silo = import ./nix/module.nix self;
      nixosModules.default = self.nixosModules.silo;

      devShells = forAllSystems (system:
        let pkgs = import nixpkgs { inherit system; };
        in {
          default = pkgs.mkShell {
            packages = with pkgs; [
              cargo
              rustc
              rustfmt
              clippy
              rust-analyzer
              pkg-config
              cmake
              clang
              mold
              sqlite
              postgresql
              openssh
              jq
              curl
            ];
          };
        });
    };
}
