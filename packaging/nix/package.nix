{
  lib,
  stdenv,
  craneLib,
  llvmPackages_23,
  bpf-linker,
  libbpf,
  bash,
  makeWrapper,
  libnotify,
  fakeroot,
}:
let
  llvmPackages = llvmPackages_23;
  bpfLinker = bpf-linker.override { llvmPackagesForLinker = llvmPackages; };
  # Aya uses Rust's architecture spelling (aarch64), not Linux's (arm64).
  arch = stdenv.hostPlatform.parsed.cpu.name;
  target = if stdenv.hostPlatform.isLittleEndian then "bpfel-unknown-none" else "bpfeb-unknown-none";
  src = lib.fileset.toSource {
    root = ../..;
    fileset = lib.fileset.unions [
      ../../LICENSE
      ../../Cargo.toml
      ../../Cargo.lock
      ../../.cargo
      ../../dotwall
      ../../dotwall-common
      ../../dotwall-ebpf
      ../../xtask
      ../../config.example.yaml
      ../dotwall.service
      ../dotwall.logrotate
    ];
  };
in
craneLib.mkCargoDerivation {
  pname = "dotwall";
  version = (builtins.fromTOML (builtins.readFile ../../dotwall/Cargo.toml)).package.version;
  inherit src;
  strictDeps = true;
  cargoArtifacts = null;
  doInstallCargoArtifacts = false;

  # Resolve runtime interpreters through the store/system profile, not FHS paths.
  postPatch = ''
    substituteInPlace dotwall/src/config.rs \
      --replace-fail '"/bin/bash"' '"${bash}/bin/bash"' \
      --replace-fail '"/bin/sh"' '"${bash}/bin/sh"' \
      --replace-fail '"/usr/bin/' '"/run/current-system/sw/bin/'
    substituteInPlace config.example.yaml \
      --replace-fail /bin/bash ${bash}/bin/bash \
      --replace-fail /bin/sh ${bash}/bin/sh \
      --replace-fail /usr/bin/ /run/current-system/sw/bin/
    substituteInPlace dotwall/src/main.rs \
      --replace-fail '"target/ebpf/dotwall-ebpf.bpf.o"' "\"$out/lib/dotwall/dotwall-ebpf.bpf.o\""
  '';

  # Keep vendoring metadata locally so evaluation does not need to build a
  # rust-src component (including when evaluating another architecture).
  cargoVendorDir = craneLib.vendorMultipleCargoDeps {
    cargoLockList = [
      ../../Cargo.lock
      ./rust-std-deps.toml
    ];
  };

  nativeBuildInputs = [
    bpfLinker
    makeWrapper
    llvmPackages.llvm
    craneLib.removeReferencesToRustToolchainHook
    craneLib.removeReferencesToVendoredSourcesHook
  ];
  env = {
    CLANG = "${llvmPackages.clang-unwrapped}/bin/clang";
    LIBCLANG_PATH = "${lib.getLib llvmPackages.libclang}/lib";
    LIBBPF_INCLUDE = "${lib.getDev libbpf}/include";
  };

  buildPhaseCargoCommand = ''
    # Do not pass the native linker/hardening flags to the BPF target.
    (
      export CARGO_ENCODED_RUSTFLAGS=$'--cfg=bpf_target_arch="${arch}"\x1f-Cdebuginfo=2\x1f-Clink-arg=--btf\x1f-Clinker=${bpfLinker}/bin/bpf-linker'
      cargo build --offline --locked --release -p dotwall-ebpf --bins \
        -Z build-std=core --target ${target} --target-dir target/ebpf-build
    )
    install -Dm644 target/ebpf-build/${target}/release/dotwall-ebpf \
      target/ebpf/dotwall-ebpf.bpf.o
    cargo build --offline --locked --release -p dotwall --bins
  '';

  doCheck = true;
  nativeCheckInputs = [ fakeroot ];
  checkPhaseCargoCommand = ''
    # Nix user namespaces remap root-owned filesystem metadata. Model it for
    # policy tests; this grants no privileges and does not run live BPF tests.
    fakeroot cargo test --offline --locked --release -p dotwall -p dotwall-common
  '';

  installPhaseCommand = ''
    install -Dm755 target/release/dotwall "$out/bin/dotwall"
    install -Dm755 target/release/dotwall-ctl "$out/bin/dotwall-ctl"
    install -Dm644 target/ebpf/dotwall-ebpf.bpf.o "$out/lib/dotwall/dotwall-ebpf.bpf.o"
    install -Dm644 config.example.yaml "$out/share/dotwall/config.example.yaml"
    install -Dm644 packaging/dotwall.logrotate "$out/share/dotwall/dotwall.logrotate"
    install -Dm644 LICENSE "$out/share/licenses/dotwall/LICENSE"
    install -d "$out/lib/systemd/system"
    substitute packaging/dotwall.service "$out/lib/systemd/system/dotwall.service" \
      --replace-fail /usr/bin/ "$out/bin/" \
      --replace-fail /usr/lib/dotwall/ "$out/lib/dotwall/"
    wrapProgram "$out/bin/dotwall-ctl" --prefix PATH : ${lib.makeBinPath [ libnotify ]}
  '';

  # Preserve the BPF object and its BTF/CO-RE metadata, even without checks.
  dontStrip = true;
  meta = {
    description = "eBPF LSM credential protection daemon and control client";
    license = lib.licenses.mit;
    mainProgram = "dotwall";
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
    ];
  };
}
