{
  nixpkgs,
  system,
  pkgs,
  module,
}:
let
  evaluate =
    extra:
    (nixpkgs.lib.nixosSystem {
      inherit system;
      modules = [
        module
        {
          system.stateVersion = "26.05";
          boot.loader.grub.enable = false;
          fileSystems."/" = {
            device = "none";
            fsType = "tmpfs";
          };
        }
        extra
      ];
    }).config;
  disabled = evaluate { };
  enabled = evaluate { services.dotwall.enable = true; };
  custom = evaluate {
    services.dotwall = {
      enable = true;
      configFile = "/etc/dotwall/custom.yaml";
      socketPath = "/run/dotwall-custom.sock";
      initialConfig = null;
    };
  };
  invalid = evaluate {
    services.dotwall = {
      enable = true;
      configFile = "relative.yaml";
    };
  };
  seeded = evaluate {
    services.dotwall = {
      enable = true;
      configFile = "/dotwall-module-test/config";
      initialConfig = pkgs.writeText "dotwall-test-config.yaml" "credential_paths: []\n";
    };
  };
  initializer = pkgs.writeText "dotwall-test-initializer.sh" seeded.systemd.services.dotwall.preStart;
in
assert !(disabled.systemd.services ? dotwall);
assert pkgs.lib.all (entry: entry.assertion) enabled.assertions;
assert enabled.systemd.services.dotwall.serviceConfig.Type == "notify";
assert enabled.systemd.services.dotwall.serviceConfig.StateDirectoryMode == "0700";
assert pkgs.lib.hasInfix "--ebpf" enabled.systemd.services.dotwall.serviceConfig.ExecStart;
assert pkgs.lib.hasInfix "custom.yaml" custom.systemd.services.dotwall.serviceConfig.ExecStart;
assert pkgs.lib.hasInfix "dotwall-custom.sock"
  custom.systemd.services.dotwall.serviceConfig.ExecReload;
assert custom.systemd.services.dotwall.preStart == "";
assert !(pkgs.lib.all (entry: entry.assertion) invalid.assertions);
pkgs.runCommand "dotwall-nixos-module-test" { } ''
  substitute ${initializer} initializer.sh \
    --replace-fail /dotwall-module-test/config "$TMPDIR/config"
  bash initializer.sh
  cmp "$TMPDIR/config" ${seeded.services.dotwall.initialConfig}
  test "$(stat -c %a "$TMPDIR/config")" = 600

  # Restart/rebuild must preserve mutations, not reinstall the seed.
  echo 'registrations: []' > "$TMPDIR/expected"
  cp "$TMPDIR/expected" "$TMPDIR/config"
  bash initializer.sh
  cmp "$TMPDIR/config" "$TMPDIR/expected"

  # A dangling symlink must not be mistaken for an absent configuration.
  rm "$TMPDIR/config"
  ln -s "$TMPDIR/missing" "$TMPDIR/config"
  bash initializer.sh
  test -L "$TMPDIR/config"
  test ! -e "$TMPDIR/missing"
  touch "$out"
''
