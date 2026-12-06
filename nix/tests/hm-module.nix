# Checks for `homeModules.default`, evaluated with Home Manager itself.
{ pkgs, home-manager, homeModule }:
let
  inherit (pkgs) lib;
  homeDirectory = if pkgs.stdenv.hostPlatform.isDarwin then "/Users/estus" else "/home/estus";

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

  # Evaluation-time expectations: name => holds.
  expectations = {
    "programs.mcp.servers.estus runs the package" =
      base.programs.mcp.servers.estus.command == "${base.programs.estus.package}/bin/estus";
    "programs.mcp.servers.estus passes the absolute config path" =
      base.programs.mcp.servers.estus.args == [ "--config" "${homeDirectory}/.config/estus/estus.toml" ];
    "programs.mcp is enabled" = base.programs.mcp.enable;
    "a double import evaluates" = twice.programs.mcp.servers.estus.args == base.programs.mcp.servers.estus.args;
    "mcp.enable = false leaves programs.mcp off" = !noMcp.programs.mcp.enable;
    "mcp.enable = false adds no server" = noMcp.programs.mcp.servers == { };
  };
  failed = lib.attrNames (lib.filterAttrs (_: holds: !holds) expectations);

  # Estus rejects the file, so the build that writes it must fail, and say why.
  expectRejected = name: settings: pattern:
    let failure = pkgs.testers.testBuildFailure (configFile (home { inherit settings; }));
    in pkgs.runCommand "estus-hm-rejects-${name}" { } ''
      grep -q -- ${lib.escapeShellArg pattern} ${failure}/testBuildFailure.log || {
        echo "expected ${lib.escapeShellArg pattern} in the validation log:" >&2
        cat ${failure}/testBuildFailure.log >&2
        exit 1
      }
      touch "$out"
    '';
in
{
  hm-module =
    assert lib.assertMsg (failed == [ ]) "Home Manager module expectations failed: ${lib.concatStringsSep "; " failed}";
    pkgs.runCommand "estus-hm-module" {
      nativeBuildInputs = [ pkgs.python3 ];
    } ''
      # The generated file is the settings as TOML, unchanged.
      python3 - ${configFile base} ${pkgs.writeText "expected.json" (builtins.toJSON settings)} <<'EOF'
      import json, sys, tomllib
      with open(sys.argv[1], "rb") as generated, open(sys.argv[2]) as expected:
          if tomllib.load(generated) != json.load(expected):
              sys.exit("estus.toml does not match programs.estus.settings")
      EOF
      touch "$out"
    '';
  # Estus reports a structural error without naming the key.
  hm-module-rejects-unknown-key = expectRejected "unknown-key" (settings // { unknown_key = true; }) "invalid configuration structure";
}
