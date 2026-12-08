# Home Manager module for Estus; exported as `homeModules.default` by flake.nix.
# `self` is this flake, the default source of `programs.estus.package`.
self:
{ config, lib, pkgs, ... }:
let
  cfg = config.programs.estus;
  tomlFormat = pkgs.formats.toml { };

  # Estus takes the config file by absolute path and never searches for one.
  configPath = "${config.xdg.configHome}/estus/estus.toml";

  # Fail the build, not the MCP client's startup, on a config Estus rejects.
  # The build sandbox can't see the SSH config file or SSH executable the
  # config may select, so those two aren't checked; everything else is.
  generated = tomlFormat.generate "estus.toml" cfg.settings;
  configFile =
    if !cfg.validate then
      generated
    else
      pkgs.runCommand "estus.toml" { nativeBuildInputs = [ cfg.package ]; } ''
        cp ${generated} estus.toml
        # Estus's error gives a line and column but never the offending key or
        # value; show the generated file they refer to. It holds no secrets.
        estus --config estus.toml config check --no-path-checks || {
          echo "programs.estus.settings as estus.toml, which Estus rejected:" >&2
          cat -n estus.toml >&2
          exit 1
        }
        cp estus.toml "$out"
      '';

  # Drop-in directories named relative to estus.toml. The build-time check has
  # only estus.toml, so it can't read them.
  relativeDropIns = lib.filter
    (key: cfg.settings ? ${key} && !lib.hasPrefix "/" (toString cfg.settings.${key}))
    [ "profiles_dir" "groups_dir" "targets_dir" ];
in
{
  options.programs.estus = {
    enable = lib.mkEnableOption "Estus, an MCP server for policy-gated operations over SSH";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "estus.packages.\${pkgs.stdenv.hostPlatform.system}.default";
      example = lib.literalExpression "estus.packages.\${pkgs.stdenv.hostPlatform.system}.automation";
      description = ''
        The Estus package. It includes the tool catalog. Use the `automation`
        package for a build that also ships an Ansible bundle.

        The module installs the package into {option}`home.packages`. The
        package puts its own OpenSSH first on `PATH`. On macOS this module sets
        `settings.ssh.executable` to Apple's {file}`/usr/bin/ssh` by default
        instead, so Keychain-backed keys and `UseKeychain` work.
      '';
    };

    settings = lib.mkOption {
      type = tomlFormat.type;
      default = { };
      example = lib.literalExpression ''
        {
          capabilities = { named = true; file_read = true; };
          selection.presets = [ "linux-health" ];
          targets.web-1.ssh_host = "web-1";
          automation.targets.web-1 = {
            destination = "web-1";
            python = "/usr/bin/python3";
          };
        }
      '';
      description = ''
        Contents of {file}`$XDG_CONFIG_HOME/estus/estus.toml`. See
        <https://github.com/aw1cks/estus/blob/main/docs/configuration.md>
        for every key. Unknown keys fail the build unless
        {option}`validate` is off. Estus does not expand `~` or environment
        variables, so use absolute paths.
      '';
    };

    mcp.enable = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Whether to add Estus to {option}`programs.mcp.servers` and turn on
        {option}`programs.mcp`. Each client then picks it up through its own
        `enableMcpIntegration`, for example
        {option}`programs.claude-code.enableMcpIntegration`.
      '';
    };

    mcp.recommendedTimeoutMs = lib.mkOption {
      type = lib.types.ints.positive;
      readOnly = true;
      # Estus's default `limits.max_timeout_secs`; checks.hm-module compares it
      # with what the package reports.
      default = (((cfg.settings.limits or { }).max_timeout_secs or 600) + 30) * 1000;
      defaultText = lib.literalExpression "(settings.limits.max_timeout_secs + 30) * 1000";
      description = ''
        A request timeout, in milliseconds, for MCP clients that have one, such
        as OMP's `timeout`. Estus ends every call by its deadline, at most
        `limits.max_timeout_secs` (600 by default) after the request arrives,
        connection setup included; this adds 30 seconds for cleanup and the
        reply. A client that gives up sooner reports a timeout while the
        operation may still be running. This value covers execution plus
        cleanup (and `--confirm-mode=external`, where confirmation completes
        before the MCP call starts). Under `--confirm-mode=elicit`, a call that
        waits for user confirmation can take up to `limits.max_timeout_secs`
        longer — up to `(2 * max_timeout_secs + 30) * 1000` — because the
        operation's deadline starts after the user confirms.

        The module doesn't add it to {option}`programs.mcp.servers`, because
        clients read that entry's fields differently; pass it to your client's
        own setting. It doesn't see an `ESTUS_MAX_TIMEOUT_SECS` override.
      '';
    };

    mcp.recommendedElicitTimeoutMs = lib.mkOption {
      type = lib.types.ints.positive;
      readOnly = true;
      default = (((cfg.settings.limits or { }).max_timeout_secs or 600) * 2 + 30) * 1000;
      defaultText = lib.literalExpression "(settings.limits.max_timeout_secs * 2 + 30) * 1000";
      description = ''
        A request timeout, in milliseconds, for MCP clients that use Estus's
        default `--confirm-mode=elicit` with confirmation-gated profiles.
        Covers up to `limits.max_timeout_secs` waiting for user confirmation
        plus up to `limits.max_timeout_secs` for the operation itself and
        30 seconds of cleanup (1230000 ms with default limits).
      '';
    };

    skills = lib.mkOption {
      type = lib.types.package;
      readOnly = true;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.skills;
      defaultText = lib.literalExpression "estus.packages.\${pkgs.stdenv.hostPlatform.system}.skills";
      description = ''
        Estus's agent skills, one directory each, such as
        `''${config.programs.estus.skills}/estus-sre`, for a client's own skill
        option. This module installs them nowhere.
      '';
    };

    validate = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Whether to load {option}`settings` with Estus at build time, so a
        rejected config fails `home-manager switch` instead of the MCP client's
        startup. The build sandbox can't see files outside the Nix store, so
        it doesn't check that the SSH config file and SSH executable you set
        (`ssh.config_file`, `ssh.executable`) exist; it does read drop-in
        directories and the catalog.
      '';
    };

    omp.enable = lib.mkEnableOption ''
      the Estus approval-guard extension for OMP. With it, OMP's own approval
      dialog confirms calls that need confirmation, instead of the MCP
      client's elicitation prompt. It also needs OMP's MCP config to launch
      Estus with {option}`omp.mcpServer`; see that option for why this module
      doesn't do that for you'';

    omp.serverName = lib.mkOption {
      type = lib.types.str;
      default = "estus";
      example = "estus-prod";
      description = ''
        The name your OMP MCP config gives the Estus server. OMP prefixes the
        server's tools with it, as `mcp__<name>_<tool>`, and the extension
        recognizes Estus's tools by that prefix. It must match the key under
        which you put {option}`omp.mcpServer` in OMP's MCP config.
      '';
    };

    omp.extensionsDir = lib.mkOption {
      type = lib.types.str;
      default = ".omp/agent/extensions";
      example = ".config/omp/agent/extensions";
      description = ''
        Where {option}`omp.extension` is linked when {option}`omp.enable` is
        on, relative to your home directory. OMP loads every {file}`*.ts` file
        in its agent directory's {file}`extensions` directory. The default
        suits OMP's default agent directory, {file}`~/.omp/agent`; OMP set up
        with `PI_CONFIG_DIR=.config/omp` uses `.config/omp/agent/extensions`.
      '';
    };

    omp.extension = lib.mkOption {
      type = lib.types.package;
      readOnly = true;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.omp-extension.override {
        estus = cfg.package;
        estusConfig = configPath;
        inherit (cfg.omp) serverName;
      };
      defaultText = lib.literalExpression "estus.packages.\${pkgs.stdenv.hostPlatform.system}.omp-extension with this module's package, config path and server name baked in";
      description = ''
        The approval-guard extension, as {file}`estus-approval-guard.ts` in
        the package. It runs {option}`package`'s `estus auth can-i` against
        {file}`$XDG_CONFIG_HOME/estus/estus.toml`, the path the
        {option}`programs.mcp.servers.estus` entry passes, not the store copy
        of the same file, so the extension and the server read one config
        even when something else replaces the file. The environment variables
        `ESTUS_OMP_BIN`, `ESTUS_OMP_CONFIG` and `ESTUS_OMP_SERVER` override
        the baked values.
      '';
    };

    omp.mcpServer = lib.mkOption {
      type = lib.types.attrs;
      readOnly = true;
      default = {
        command = "${cfg.package}/bin/estus";
        args = [ "--config" configPath "--confirm-mode=external" ];
      };
      defaultText = lib.literalExpression ''
        {
          command = "''${config.programs.estus.package}/bin/estus";
          args = [ "--config" "<estus.toml>" "--confirm-mode=external" ];
        }
      '';
      description = ''
        The MCP server entry for OMP: `command` and `args` for its MCP config
        (for example the {file}`mcp.json` entry under the name
        {option}`omp.serverName`). `--confirm-mode=external` makes Estus stop
        prompting through MCP elicitation, because the extension confirms
        instead.

        The module does not put this in {option}`programs.mcp.servers`.
        Other clients read that entry through their `enableMcpIntegration`,
        and with this flag they would lose Estus's own confirmation prompt
        and run calls that need confirmation unconfirmed. Only point a client
        at this entry if it runs the extension. OMP's MCP config is yours;
        add the entry to it yourself.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    # Apple's ssh reads Keychain-backed keys and `UseKeychain`; OpenSSH from
    # nixpkgs doesn't. nixpkgs needs macOS 14 or later, whose ssh supports
    # every option Estus passes.
    programs.estus.settings = lib.mkIf pkgs.stdenv.hostPlatform.isDarwin {
      ssh.executable = lib.mkDefault "/usr/bin/ssh";
    };

    assertions = [
      {
        assertion = !cfg.validate || relativeDropIns == [ ];
        message = ''
          programs.estus.settings: ${lib.concatStringsSep ", " relativeDropIns} names a
          directory relative to estus.toml, which the build-time check can't
          read. Put those profiles, groups or targets in programs.estus.settings
          itself (`profiles`, `groups`, `targets`), which merges across modules;
          use an absolute path, such as a directory in the Nix store; or set
          programs.estus.validate = false.
        '';
      }
    ];

    xdg.configFile."estus/estus.toml".source = configFile;

    # So `estus auth explain` and `estus doctor` run from a shell.
    home.packages = [ cfg.package ];

    programs.mcp = lib.mkIf cfg.mcp.enable {
      enable = lib.mkDefault true;
      servers.estus = {
        command = "${cfg.package}/bin/estus";
        args = [ "--config" configPath ];
      };
    };

    # OMP loads extensions from its agent directory. Estus's MCP entry for OMP
    # (`omp.mcpServer`) is left to the user's own OMP MCP config.
    home.file = lib.mkIf cfg.omp.enable {
      "${cfg.omp.extensionsDir}/estus-approval-guard.ts".source =
        "${cfg.omp.extension}/estus-approval-guard.ts";
    };
  };
}
