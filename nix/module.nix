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

  storageType = cfg.settings.storage.type or "fs";
  typedTokenSettings =
    lib.optionalAttrs (cfg.jwksUrl != null) {
      "jwks-url" = cfg.jwksUrl;
    }
    // lib.optionalAttrs (cfg.revocationsUrl != null) {
      "revocations-url" = cfg.revocationsUrl;
    }
    // lib.optionalAttrs (cfg.revocationWebhookSecretFile != null) {
      "revocation-webhook-secret-file" = "/run/credentials/silo.service/revocation-webhook-secret";
    };
  typedSettings =
    lib.optionalAttrs (cfg.lifecycleInterval != null) {
      "lifecycle-interval" = cfg.lifecycleInterval;
    }
    // lib.optionalAttrs (typedTokenSettings != { }) {
      auth.token = typedTokenSettings;
    };
  effectiveSettings = lib.recursiveUpdate (
    {
      database.url = "sqlite:///var/lib/silo/silo.db?mode=rwc";
      storage = {
        type = "fs";
      } // lib.optionalAttrs (storageType == "fs") {
        path = "/var/lib/silo/data";
      };
    }
  ) (lib.recursiveUpdate typedSettings cfg.settings);
  effectiveCredentials =
    lib.optionalAttrs (cfg.revocationWebhookSecretFile != null) {
      "revocation-webhook-secret" = cfg.revocationWebhookSecretFile;
    }
    // cfg.credentials;
  generatedConfigFile = format.generate "server.toml" effectiveSettings;
  usingGeneratedConfig = cfg.configFile == generatedConfigFile;

  isSafeRuntimePath =
    p:
    let
      s = toString p;
    in
    (lib.hasPrefix "/" s || lib.hasPrefix "$CREDENTIALS_DIRECTORY/" s)
    && !lib.hasPrefix "/nix/store/" s;

  secretFilePaths =
    let
      auth = effectiveSettings.auth or { };
      token = auth.token or { };
      proxy = auth.proxy or { };
      s3 = auth.s3 or { };
      tls = cfg.settings.tls or { };
      pick = attrs: keys: lib.filter (v: v != null) (map (k: attrs.${k} or null) keys);
    in
    (pick token [
      "hs512-secret-file"
      "hs512_secret_file"
      "mldsa65-secret-file"
      "mldsa65_secret_file"
      "hs256-secret-file"
      "hs256_secret_file"
      "revocation-webhook-secret-file"
      "revocation_webhook_secret_file"
    ])
    ++ (pick proxy [
      "proxy-secret-file"
      "proxy_secret_file"
    ])
    ++ (pick s3 [
      "kek-file"
      "kek_file"
    ])
    ++ (pick tls [
      "key-file"
      "key_file"
    ]);

  checkedConfigFile =
    if usingGeneratedConfig then
      pkgs.runCommand "checked-silo-server.toml"
        {
          configFile = cfg.configFile;
        }
        ''
          ${cfg.package}/bin/silo serve --mode check-config -f "$configFile"
          cp "$configFile" "$out"
        ''
    else
      cfg.configFile;

  isLocalDefault = p: p == "/var/lib/silo" || lib.hasPrefix "/var/lib/silo/" p;

  extraStoragePaths =
    let
      storage = effectiveSettings.storage or { };
      fsPathStr = if (storage.path or null) != null then toString storage.path else "";
      fsPath = lib.optionals (
        (storage.type or "") == "fs"
        && (storage.path or null) != null
        && lib.hasPrefix "/" fsPathStr
        && !isLocalDefault fsPathStr
      ) [ fsPathStr ];
      ecVolumes = lib.filter (v: lib.hasPrefix "/" v && !isLocalDefault v) (
        map toString (storage.volumes or [ ])
      );
    in
    fsPath ++ ecVolumes;

  extraDbPaths =
    let
      url = effectiveSettings.database.url or "";
      withoutScheme =
        if lib.hasPrefix "sqlite://" url then
          lib.removePrefix "sqlite://" url
        else if lib.hasPrefix "sqlite:" url then
          lib.removePrefix "sqlite:" url
        else
          "";
      dbFile = builtins.head (lib.splitString "?" withoutScheme);
      dbDir = builtins.dirOf dbFile;
    in
    lib.optionals (lib.hasPrefix "/" dbFile && dbDir != "/" && !isLocalDefault dbDir) [ dbDir ];

  extraReadWritePaths = lib.unique (extraStoragePaths ++ extraDbPaths);

  siloAdminShim = pkgs.writeShellScript "silo-admin-shim" ''
    if [ -n "''${SILO_ADMIN_PWD:-}" ]; then
      cd -- "$SILO_ADMIN_PWD" || >&2 printf 'Warning: Failed to change directory to %s\n' "$SILO_ADMIN_PWD"
    fi

    exec ${lib.escapeShellArg "${cfg.package}/bin/silo"} admin -f ${lib.escapeShellArg "${checkedConfigFile}"} "$@"
  '';

  siloAdminRunArgs =
    [
      "--quiet"
      "--wait"
      "--collect"
      "--service-type=exec"
    ]
    ++ lib.optionals (cfg.environmentFile != null) [
      "--property=EnvironmentFile=${cfg.environmentFile}"
    ]
    ++ lib.mapAttrsToList (name: path: "--property=LoadCredential=${name}:${path}") effectiveCredentials
    ++ [
      "--property=StateDirectory=silo"
      "--property=StateDirectoryMode=0750"
      "--property=User=${cfg.user}"
      "--property=Group=${cfg.group}"
      "--property=UMask=0077"
    ]
    ++ map (p: "--property=ReadWritePaths=${p}") extraReadWritePaths
    ++ [
      "--working-directory=/"
    ];

  siloAdminWrapper = pkgs.writeShellScriptBin "silo-admin" ''
    io_flag="--pipe"
    if [ -t 0 ] && [ -t 1 ]; then
      io_flag="--pty"
    fi
    exec systemd-run \
      "$io_flag" \
      ${lib.escapeShellArgs siloAdminRunArgs} \
      "--setenv=SILO_ADMIN_PWD=$PWD" \
      -- \
      ${lib.escapeShellArg "${siloAdminShim}"} "$@"
  '';

  hasLocalPostgresDB =
    let
      url = effectiveSettings.database.url or "";
      isPostgres = lib.hasPrefix "postgresql://" url || lib.hasPrefix "postgres://" url;
      localStrings = [
        "localhost"
        "127.0.0.1"
        "::1"
        "/run/postgresql"
      ];
      hasLocalStrings = lib.any (lib.flip lib.hasInfix url) localStrings;
    in
    config.services.postgresql.enable && isPostgres && hasLocalStrings;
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
      type = types.nullOr types.str;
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
      default = generatedConfigFile;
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

    jwksUrl = lib.mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Optional PQ JWKS URL for dynamic ML-DSA-65 verification key discovery.";
    };

    revocationsUrl = lib.mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Optional revocation feed URL polled for revoked token JTIs.";
    };

    revocationWebhookSecretFile = lib.mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Optional host path to the HMAC-SHA256 secret for POST /api/v1/internal/revocations (loaded via systemd LoadCredential).";
    };

    lifecycleInterval = lib.mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Optional background S3 bucket lifecycle expiration sweep interval (e.g. \"1h\").";
    };

    logFormat = lib.mkOption {
      type = types.enum [
        "pretty"
        "json"
      ];
      default = "pretty";
      description = "Log output format for silo serve (sets SILO_LOG_FORMAT).";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion =
          !usingGeneratedConfig
          || cfg.environmentFile != null
          || (effectiveSettings.auth or null) != null;
        message = "Either services.silo.configFile, services.silo.environmentFile, or services.silo.settings.auth / jwksUrl must be configured.";
      }
      {
        assertion = cfg.environmentFile == null || isSafeRuntimePath cfg.environmentFile;
        message = "services.silo.environmentFile must be an absolute path outside the Nix store.";
      }
      {
        assertion = lib.all isSafeRuntimePath (builtins.attrValues effectiveCredentials);
        message = "services.silo.credentials and revocationWebhookSecretFile source files must be absolute runtime paths outside the Nix store.";
      }
      {
        assertion = lib.all isSafeRuntimePath secretFilePaths;
        message = "Secret file paths in services.silo.settings.{auth.token,auth.proxy,auth.s3,tls} must be absolute runtime paths outside the Nix store.";
      }
    ];

    users.users = lib.mkIf (cfg.user == "silo") {
      silo = {
        isSystemUser = true;
        group = cfg.group;
        home = "/var/lib/silo";
      };
    };

    users.groups = lib.mkIf (cfg.group == "silo") {
      silo = { };
    };

    systemd.tmpfiles.rules = map (
      dir: "d ${dir} 0750 ${cfg.user} ${cfg.group} -"
    ) extraReadWritePaths;

    systemd.services.silo = {
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ] ++ lib.optionals hasLocalPostgresDB [ "postgresql.service" ];
      requires = lib.optionals hasLocalPostgresDB [ "postgresql.service" ];
      wants = [ "network-online.target" ];

      environment = {
        SILO_LOG_FORMAT = cfg.logFormat;
      };

      serviceConfig = {
        ExecStart = "${lib.escapeShellArg "${cfg.package}/bin/silo"} serve -f ${lib.escapeShellArg "${checkedConfigFile}"} --mode ${lib.escapeShellArg cfg.mode}";
        EnvironmentFile = lib.mkIf (cfg.environmentFile != null) cfg.environmentFile;
        LoadCredential = lib.mkIf (effectiveCredentials != { }) (
          lib.mapAttrsToList (name: path: "${name}:${path}") effectiveCredentials
        );
        StateDirectory = "silo";
        StateDirectoryMode = "0750";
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
        ReadWritePaths = extraReadWritePaths;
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
