self:
{
  lib,
  pkgs,
  config,
  ...
}:

let
  inherit (lib) types;

  cfg = config.services.silo;
  format = pkgs.formats.toml { };

  usesRuntimeAuthFiles = cfg.credentials != { } || (cfg.settings.auth or null) != null;

  checkedConfigFile =
    if usesRuntimeAuthFiles then
      cfg.configFile
    else
      pkgs.runCommand "checked-silo-server.toml"
        {
          configFile = cfg.configFile;
        }
        ''
          ${cfg.package}/bin/silo serve --mode check-config -f $configFile
          cat <$configFile >$out
        '';

  siloAdminShim = pkgs.writeShellScript "silo-admin-shim" ''
    if [ -n "$SILO_ADMIN_PWD" ]; then
      cd "$SILO_ADMIN_PWD" || >&2 echo "Warning: Failed to change directory to $SILO_ADMIN_PWD"
    fi

    exec ${cfg.package}/bin/silo admin -f ${checkedConfigFile} "$@"
  '';

  siloAdminWrapper = pkgs.writeShellScriptBin "silo-admin" ''
    exec systemd-run \
      --quiet \
      --pipe \
      --pty \
      --wait \
      --collect \
      --service-type=exec \
      ${lib.optionalString (cfg.environmentFile != null) "--property=EnvironmentFile=${cfg.environmentFile} \\"}
      ${lib.concatMapStringsSep "\n      " (c: "--property=LoadCredential=${c} \\") (lib.mapAttrsToList (name: path: "${name}:${path}") cfg.credentials)}
      --property=DynamicUser=yes \
      --property=User=${cfg.user} \
      --property=Environment=SILO_ADMIN_PWD=$(pwd) \
      --working-directory / \
      -- \
      ${siloAdminShim} "$@"
  '';

  hasLocalPostgresDB =
    let
      url = cfg.settings.database.url or "";
      localStrings = [
        "localhost"
        "127.0.0.1"
        "/run/postgresql"
      ];
      hasLocalStrings = lib.any (lib.flip lib.hasInfix url) localStrings;
    in
    config.services.postgresql.enable && lib.hasPrefix "postgresql://" url && hasLocalStrings;

  extraStoragePaths =
    let
      storage = cfg.settings.storage or { };
      isLocalDefault = p: p == "/var/lib/silo" || lib.hasPrefix "/var/lib/silo/" p;
      fsPath = lib.optionals ((storage.type or "") == "fs" && (storage.path or null) != null && !isLocalDefault storage.path) [ storage.path ];
      ecVolumes = lib.filter (v: lib.hasPrefix "/" v && !isLocalDefault v) (storage.volumes or [ ]);
    in
    fsPath ++ ecVolumes;
in
{
  options.services.silo = {
    enable = lib.mkEnableOption "silo, the Servworks S3 object storage server";

    package = lib.mkOption {
      type = types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.silo;
      description = "Package containing the unified silo binary.";
    };

    environmentFile = lib.mkOption {
      type = types.nullOr types.path;
      default = null;
      description = "Optional EnvironmentFile loaded into silo.service.";
    };

    credentials = lib.mkOption {
      type = types.attrsOf types.str;
      default = { };
      description = "systemd LoadCredential entries (name -> host path) exposed under /run/credentials/silo.service/<name>.";
    };

    user = lib.mkOption {
      type = types.str;
      default = "silo";
      description = "System user under which silo runs.";
    };

    group = lib.mkOption {
      type = types.str;
      default = "silo";
      description = "System group under which silo runs.";
    };

    settings = lib.mkOption {
      type = format.type;
      default = { };
      description = "Structured TOML configuration of silo.";
    };

    configFile = lib.mkOption {
      type = types.path;
      default = format.generate "server.toml" cfg.settings;
      defaultText = "generated from `services.silo.settings`";
      description = "Path to an existing silo configuration file.";
    };

    mode = lib.mkOption {
      type = types.enum [
        "monolithic"
        "heal"
      ];
      default = "monolithic";
      description = "Mode in which to run silo serve.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.environmentFile != null || (cfg.settings.auth or null) != null;
        message = "Either services.silo.environmentFile or services.silo.settings.auth must be configured.";
      }
      {
        assertion = cfg.environmentFile == null || !lib.isStorePath cfg.environmentFile;
        message = "services.silo.environmentFile must be an absolute path outside the Nix store.";
      }
      {
        assertion = lib.all (path: lib.hasPrefix "/" path && !lib.hasPrefix "/nix/store/" path) (builtins.attrValues cfg.credentials);
        message = "services.silo.credentials source files must be absolute runtime paths outside the Nix store.";
      }
    ];

    services.silo.settings = {
      database.url = lib.mkDefault "sqlite:///var/lib/silo/silo.db?mode=rwc";
      storage = lib.mkDefault {
        type = "fs";
        path = "/var/lib/silo/data";
      };
    };

    systemd.services.silo = {
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ] ++ lib.optionals hasLocalPostgresDB [ "postgresql.service" ];
      requires = lib.optionals hasLocalPostgresDB [ "postgresql.service" ];
      wants = [ "network-online.target" ];

      serviceConfig = {
        ExecStart = "${cfg.package}/bin/silo serve -f ${checkedConfigFile} --mode ${cfg.mode}";
        EnvironmentFile = lib.mkIf (cfg.environmentFile != null) cfg.environmentFile;
        LoadCredential = lib.mkIf (cfg.credentials != { }) (
          lib.mapAttrsToList (name: path: "${name}:${path}") cfg.credentials
        );
        StateDirectory = "silo";
        StateDirectoryMode = "0750";
        DynamicUser = true;
        User = cfg.user;
        Group = cfg.group;
        Restart = "on-failure";
        RestartSec = 5;

        CapabilityBoundingSet = [ "" ];
        DeviceAllow = "";
        DevicePolicy = "closed";
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateTmp = true;
        PrivateUsers = true;
        ProcSubset = "pid";
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectHome = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectProc = "invisible";
        ProtectSystem = "strict";
        ReadWritePaths = extraStoragePaths;
        RemoveIPC = true;
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [
          "@system-service"
          "~@resources"
          "~@privileged"
        ];
        UMask = "0077";
      };
    };

    environment.systemPackages = [
      cfg.package
      siloAdminWrapper
    ];
  };
}
