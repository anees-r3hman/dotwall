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
      # Keep the Rust LLVM major and llvmPackages in package.nix in sync.
      rustToolchainFor =
        system:
        (pkgsFor system).rust-bin.nightly."2026-10-26".minimal.override {
          extensions = [ "rust-src" ];
        };
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
          rustToolchain = rustToolchainFor system;
          dotwall = pkgs.callPackage ./packaging/nix/package.nix {
            craneLib = (crane.mkLib pkgs).overrideToolchain rustToolchain;
          };
        in
        {
          inherit dotwall;
          default = dotwall;
        }
      );

      # Development shell for the non-Nix build path (e.g. `cargo xtask
      # build-ebpf` / `make build`). The package build already sets these in
      # package.nix; this exposes the same tools and env vars to a plain shell
      # so bindgen can find libclang and the C shims can be compiled.
      devShells = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
          llvmPackages = pkgs.llvmPackages_23;
          bpfLinker = pkgs.bpf-linker.override {
            llvmPackagesForLinker = llvmPackages;
          };
        in
        {
          default = pkgs.mkShell {
            nativeBuildInputs = [
              bpfLinker
              (rustToolchainFor system)
              llvmPackages.clang
              llvmPackages.libclang
              pkgs.libbpf
              pkgs.pkg-config
            ];
            CLANG = "${llvmPackages.clang-unwrapped}/bin/clang";
            LIBCLANG_PATH = "${pkgs.lib.getLib llvmPackages.libclang}/lib";
            LIBBPF_INCLUDE = "${pkgs.lib.getDev pkgs.libbpf}/include";
          };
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
