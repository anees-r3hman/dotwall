{
  config,
  lib,
  pkgs,
  utils,
  ...
}:
let
  cfg = config.services.dotwall;
  yamlFormat = pkgs.formats.yaml { };
in
{
  options.services.dotwall = {
    enable = lib.mkEnableOption "dotwall credential protection";

    package = lib.mkOption {
      type = lib.types.package;
      description = "The dotwall package, including its matching eBPF object.";
    };

    configFile = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/dotwall/config";
      description = ''
        Absolute path to a mutable, root-owned regular YAML file. Its parent
        directory and resolved ancestors must not be writable by other users.
        Custom parent directories must already exist.
      '';
    };

    initialConfig = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      # Explicit rather than relying on the daemon's built-in defaults:
      # older daemon defaults protected broad ~/.config and ~/.local
      # trees, which can exceed the 65536-inode alias table on hosts
      # with large caches/container stores and then fail to start.
      default = yamlFormat.generate "dotwall-config.yaml" {
        daemon.audit_log = "/var/log/dotwall/events.jsonl";
        credential_paths = [
          "/home/*/.ssh"
          "/home/*/.gnupg"
          "/home/*/.aws"
          "/home/*/.azure"
          "/home/*/.config/gcloud"
          "/home/*/.docker/config.json"
          "/home/*/.kube/config"
          "/home/*/.npmrc"
          "/home/*/.netrc"
        ];
        config_paths = [ ];
        interpreters = [
          "/bin/sh"
        ]
        ++ map (name: "/run/current-system/sw/bin/${name}") [
          "bash"
          "sh"
          "python3"
          "perl"
          "ruby"
          "node"
        ];
      };
      description = ''
        YAML configuration copied with mode 0600 on first start only. Existing
        files are never overwritten, preserving dotwall-ctl registrations.
        Changes to this option do not update an existing configuration.
        Set null to manage configFile yourself. Contents enter the Nix store;
        do not include secrets.
      '';
    };

    socketPath = lib.mkOption {
      type = lib.types.str;
      default = "/run/dotwall.sock";
      description = ''
        Absolute control socket path, overriding daemon.socket_path in YAML.
        Its root-owned parent directory must already exist and be secure.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = lib.hasPrefix "/" cfg.configFile && lib.hasPrefix "/" cfg.socketPath;
        message = "dotwall configFile and socketPath must be absolute paths.";
      }
      {
        assertion = lib.versionAtLeast config.boot.kernelPackages.kernel.version "6.16";
        message = "dotwall requires Linux 6.16 or newer.";
      }
      {
        assertion = lib.elem "bpf" config.security.lsm;
        message = ''dotwall requires "bpf" in security.lsm (append it with lib.mkAfter).'';
      }
    ];

    environment.systemPackages = [ cfg.package ];

    systemd.services.dotwall = {
      description = "dotwall credential protection daemon";
      wantedBy = [ "multi-user.target" ];
      before = [ "multi-user.target" ];
      after = [
        "local-fs.target"
        "sys-kernel-tracing.mount"
      ];
      requires = [ "sys-kernel-tracing.mount" ];

      preStart = lib.optionalString (cfg.initialConfig != null) ''
        config=${lib.escapeShellArg cfg.configFile}
        if [ ! -e "$config" ] && [ ! -L "$config" ]; then
          install -m0600 ${lib.escapeShellArg cfg.initialConfig} "$config"
        fi
      '';

      serviceConfig = {
        Type = "notify";
        NotifyAccess = "main";
        TimeoutStartSec = 90;
        ExecStart = utils.escapeSystemdExecArgs [
          "${cfg.package}/bin/dotwall"
          "--config"
          cfg.configFile
          "--ebpf"
          "${cfg.package}/lib/dotwall/dotwall-ebpf.bpf.o"
          "--socket"
          cfg.socketPath
        ];
        ExecReload = utils.escapeSystemdExecArgs [
          "${cfg.package}/bin/dotwall-ctl"
          "--socket"
          cfg.socketPath
          "reload"
        ];
        Restart = "on-failure";
        RestartSec = 5;
        User = "root";
        LimitMEMLOCK = "infinity";
        CapabilityBoundingSet = [
          "CAP_BPF"
          "CAP_PERFMON"
          "CAP_SYS_ADMIN"
          "CAP_DAC_READ_SEARCH"
          "CAP_SYS_PTRACE"
          "CAP_AUDIT_WRITE"
          "CAP_SYS_RESOURCE"
        ];
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ReadWritePaths = [
          (builtins.dirOf cfg.configFile)
          (builtins.dirOf cfg.socketPath)
        ];
        StateDirectory = "dotwall";
        StateDirectoryMode = "0700";
        LogsDirectory = "dotwall";
        LogsDirectoryMode = "0700";
        PrivateTmp = true;
        ProtectHome = false;
        ProtectControlGroups = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        RestrictAddressFamilies = [
          "AF_UNIX"
          "AF_NETLINK"
        ];
        UMask = "0077";
      };
    };

    services.logrotate.settings.dotwall = {
      files = [ "/var/log/dotwall/events.jsonl" ];
      frequency = "weekly";
      rotate = 4;
      size = "10M";
      compress = true;
      missingok = true;
      notifempty = true;
      copytruncate = true;
      su = "root root";
    };
  };
}
