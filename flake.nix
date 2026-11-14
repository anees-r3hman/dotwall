{
  description = "dotwall credential protection daemon";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    crane.url = "github:ipetkov/crane";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      crane,
      rust-overlay,
      ...
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      pkgsFor =
        system:
        import nixpkgs {
          inherit system;
          overlays = [ rust-overlay.overlays.default ];
        };
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
          # Keep the Rust LLVM major and llvmPackages in package.nix in sync.
          rustToolchain = pkgs.rust-bin.nightly."2026-10-26".minimal.override {
            extensions = [ "rust-src" ];
          };
          dotwall = pkgs.callPackage ./packaging/nix/package.nix {
            craneLib = (crane.mkLib pkgs).overrideToolchain rustToolchain;
          };
        in
        {
          inherit dotwall;
          default = dotwall;
        }
      );

      nixosModules.dotwall = { lib, pkgs, ... }: {
        imports = [ ./packaging/nix/module.nix ];
        services.dotwall.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.dotwall;
      };
      nixosModules.default = self.nixosModules.dotwall;

      checks = forAllSystems (system: {
        package = self.packages.${system}.dotwall;
        nixos-module = import ./packaging/nix/module-test.nix {
          inherit nixpkgs system;
          pkgs = pkgsFor system;
          module = self.nixosModules.dotwall;
        };
      });

      formatter = forAllSystems (system: (pkgsFor system).nixfmt);
    };
}
