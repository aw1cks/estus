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
        operation may still be running. A call that waits for user
        confirmation can take up to `limits.max_timeout_secs` longer, because
        the operation's deadline starts after the user confirms.

        The module doesn't add it to {option}`programs.mcp.servers`, because
        clients read that entry's fields differently; pass it to your client's
        own setting. It doesn't see an `ESTUS_MAX_TIMEOUT_SECS` override.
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
  };
}
