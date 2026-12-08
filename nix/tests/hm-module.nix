# Checks for `homeModules.default`, evaluated with Home Manager itself.
{ pkgs, home-manager, homeModule }:
let
  inherit (pkgs) lib;
  isDarwin = pkgs.stdenv.hostPlatform.isDarwin;
  homeDirectory = if isDarwin then "/Users/estus" else "/home/estus";

  # The evaluated Home Manager configuration of `modules`, with Estus enabled
  # and `settings` as its config.
  home = { settings, modules ? [ homeModule ], estus ? { } }:
    (home-manager.lib.homeManagerConfiguration {
      inherit pkgs;
      modules = modules ++ [
        {
          home = {
            username = "estus";
            inherit homeDirectory;
            stateVersion = "26.05";
          };
          programs.estus = { enable = true; inherit settings; } // estus;
        }
      ];
    }).config;
  configFile = config: config.xdg.configFile."estus/estus.toml".source;

  # The example in docs/clients.md#home-manager.
  settings = {
    capabilities.named = true;
    selection.allow = [ "observe_cpu" "observe_memory" ];
    targets.web-1.ssh_host = "web-1";
    automation.targets.web-1.destination = "web-1";
  };
  base = home { inherit settings; };
  # Imported directly and again through another module, as a shared
  # configuration library would.
  twice = home { inherit settings; modules = [ homeModule { imports = [ homeModule ]; } ]; };
  noMcp = home { inherit settings; estus.mcp.enable = false; };
  ownSsh = home { settings = settings // { ssh.executable = "/opt/ssh/bin/ssh"; }; };
  # What estus.toml holds: `settings` and the module's own defaults.
  generatedSettings = lib.recursiveUpdate settings (lib.optionalAttrs isDarwin { ssh.executable = "/usr/bin/ssh"; });
  # Home Manager throws on a failed assertion when `config` is read.
  evaluates = config: (builtins.tryEval config.programs.estus.enable).success;
  relativeDropIn = settings // { targets_dir = "targets.d"; };
  ompExtension = "estus-approval-guard.ts";
  ompOn = home { inherit settings; estus.omp.enable = true; };
  ompCustom = home { inherit settings; estus = { omp.enable = true; omp.serverName = "estus-prod"; omp.extensionsDir = ".config/omp/agent/extensions"; }; };

  # Evaluation-time expectations: name => holds.
  expectations = {
    "programs.mcp.servers.estus runs the package" =
      base.programs.mcp.servers.estus.command == "${base.programs.estus.package}/bin/estus";
    "the package is in home.packages" = lib.elem base.programs.estus.package base.home.packages;
    "programs.mcp.servers.estus passes the absolute config path" =
      base.programs.mcp.servers.estus.args == [ "--config" "${homeDirectory}/.config/estus/estus.toml" ];
    "programs.mcp is enabled" = base.programs.mcp.enable;
    "a double import evaluates" = twice.programs.mcp.servers.estus.args == base.programs.mcp.servers.estus.args;
    "mcp.enable = false leaves programs.mcp off" = !noMcp.programs.mcp.enable;
    "mcp.enable = false adds no server" = noMcp.programs.mcp.servers == { };
    "macOS defaults ssh.executable to Apple's ssh, elsewhere it's unset" =
      (base.programs.estus.settings.ssh.executable or null) == (if isDarwin then "/usr/bin/ssh" else null);
    "settings.ssh.executable overrides that default" =
      ownSsh.programs.estus.settings.ssh.executable == "/opt/ssh/bin/ssh";
    "a relative drop-in directory fails an assertion" = !evaluates (home { settings = relativeDropIn; });
    "a relative drop-in directory is allowed with validate = false" =
      evaluates (home { settings = relativeDropIn; estus.validate = false; });
    "recommendedTimeoutMs follows limits.max_timeout_secs" =
      (home { settings = settings // { limits.max_timeout_secs = 900; }; }).programs.estus.mcp.recommendedTimeoutMs == 930000;
    "recommendedElicitTimeoutMs covers confirmation wait plus operation timeout" =
      base.programs.estus.mcp.recommendedElicitTimeoutMs == 1230000
      && (home { settings = settings // { limits.max_timeout_secs = 900; }; }).programs.estus.mcp.recommendedElicitTimeoutMs == 1830000;
    "omp.enable links the extension into OMP's default extensions directory" =
      ompOn.home.file ? ".omp/agent/extensions/${ompExtension}"
      && ompOn.home.file.".omp/agent/extensions/${ompExtension}".source == "${ompOn.programs.estus.omp.extension}/${ompExtension}";
    "omp.extensionsDir moves the link" =
      ompCustom.home.file ? ".config/omp/agent/extensions/${ompExtension}"
      && !(ompCustom.home.file ? ".omp/agent/extensions/${ompExtension}");
    "the extension is not linked unless omp.enable is set" =
      !(base.home.file ? ".omp/agent/extensions/${ompExtension}");
    "omp.mcpServer runs the package with external confirmation" =
      ompOn.programs.estus.omp.mcpServer == {
        command = "${ompOn.programs.estus.package}/bin/estus";
        args = [ "--config" "${homeDirectory}/.config/estus/estus.toml" "--confirm-mode=external" ];
      };
    "the shared programs.mcp.servers.estus entry never asks for external confirmation" =
      !(lib.any (lib.hasPrefix "--confirm-mode") ompOn.programs.mcp.servers.estus.args)
      && ompOn.programs.mcp.servers.estus.args == base.programs.mcp.servers.estus.args;
  };
  failed = lib.attrNames (lib.filterAttrs (_: holds: !holds) expectations);

  # Configs the build must check, each without a target in `settings` or with
  # files the sandbox can't see.
  targetsDir = pkgs.writeTextDir "targets.d/web-1.toml" ''
    ssh_host = "web-1"
  '';
  validationCases = {
    targets = settings;
    workstation = { mode = "workstation"; };
    targets-dir = removeAttrs settings [ "targets" ] // { targets_dir = "${targetsDir}/targets.d"; };
    ssh-files-outside-the-store = settings // {
      ssh = {
        config_file = "${homeDirectory}/.ssh/estus_config";
        executable = "/usr/bin/ssh";
      };
    };
  };
  # Each case builds as is, and fails to build with an unknown key.
  validated = lib.mapAttrs (_: settings: configFile (home { inherit settings; })) validationCases;
  rejected = lib.mapAttrs (_: settings:
    pkgs.testers.testBuildFailure (configFile (home { settings = settings // { unknown_key = true; }; }))
  ) validationCases;
in
{
  hm-module =
    assert lib.assertMsg (failed == [ ]) "Home Manager module expectations failed: ${lib.concatStringsSep "; " failed}";
    pkgs.runCommand "estus-hm-module" {
      nativeBuildInputs = [ pkgs.python3 pkgs.jq base.programs.estus.package ];
    } ''
      # The generated file is the settings as TOML, unchanged apart from the
      # module's defaults.
      python3 - ${configFile base} ${pkgs.writeText "expected.json" (builtins.toJSON generatedSettings)} <<'EOF'
      import json, sys, tomllib
      with open(sys.argv[1], "rb") as generated, open(sys.argv[2]) as expected:
          if tomllib.load(generated) != json.load(expected):
              sys.exit("estus.toml does not match programs.estus.settings")
      EOF
      # The module's copy of Estus's default max_timeout_secs matches the package.
      max=$(estus --config ${configFile base} config check --no-path-checks --json | jq .limits.max_timeout_secs)
      expected=$(( (max + 30) * 1000 ))
      [ "$expected" = ${toString base.programs.estus.mcp.recommendedTimeoutMs} ] || {
        echo "recommendedTimeoutMs is ${toString base.programs.estus.mcp.recommendedTimeoutMs}, expected $expected" >&2
        exit 1
      }
      # programs.estus.skills holds the skill directories.
      test -f ${base.programs.estus.skills}/estus-sre/SKILL.md
      # The extension has the package, the config path the MCP entry passes
      # and the server name baked in, and no placeholder left.
      ext=${ompOn.programs.estus.omp.extension}/${ompExtension}
      grep -qF '"${ompOn.programs.estus.package}/bin/estus"' "$ext"
      grep -qF '"${homeDirectory}/.config/estus/estus.toml"' "$ext"
      grep -qF '"estus"' "$ext"
      ! grep -qE '@(estusBin|estusConfig|serverName)@' "$ext" || {
        echo "the extension still holds a placeholder:" >&2
        grep -nE '@(estusBin|estusConfig|serverName)@' "$ext" >&2
        exit 1
      }
      grep -qF '"estus-prod"' ${ompCustom.programs.estus.omp.extension}/${ompExtension}
      touch "$out"
    '';
  hm-module-validation = pkgs.runCommand "estus-hm-module-validation" { } ''
    ${lib.concatMapAttrsStringSep "\n" (name: file: ": ${name} validated: ${file}") validated}
    # Estus reports a structural error without naming the key; the module then
    # prints the numbered file, so the reported line shows the key.
    ${lib.concatMapAttrsStringSep "\n" (name: failure: ''
      log=${failure}/testBuildFailure.log
      grep -q 'invalid configuration structure' "$log" || {
        echo "${name}: expected an unknown-key error in the validation log:" >&2
        cat "$log" >&2
        exit 1
      }
      line=$(grep -o '"line":[0-9]*' "$log" | head -n 1 | cut -d: -f2)
      grep -qE "^ *$line"$'\t'"unknown_key = true$" "$log" || {
        echo "${name}: expected line $line of the numbered estus.toml to be the unknown key:" >&2
        cat "$log" >&2
        exit 1
      }
    '') rejected}
    touch "$out"
  '';
}
