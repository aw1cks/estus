{ ... }:
{
  perSystem = { pkgs, estusBuild, estusDev, ... }:
    let
      inherit (estusBuild) craneLib package directModuleBundle;
      inherit (estusDev) fuzzLib;
      devMcp = pkgs.writeShellScriptBin "estus-dev-mcp" ''
        unset ESTUS_CONFIG ESTUS_SSH_CONFIG ESTUS_SSH ESTUS_CATALOG_ROOT \
          ESTUS_ANSIBLE_BUNDLE
        export ESTUS_ANSIBLE_BUNDLE=${directModuleBundle}
        # Workstation mode is an explicit opt-in; the developer client relies on
        # open destinations, so it must pass the flag itself.
        exec ${package}/bin/estus --workstation "$@"
      '';
    in
    {
      legacyPackages.dev-mcp = devMcp;
      apps.dev-mcp = {
        type = "app";
        program = "${devMcp}/bin/estus-dev-mcp";
      };
      devShells.default = craneLib.devShell {
        checks = { inherit package; };
        # crane supplies cargo, rustc, rustfmt, and clippy from its toolchain.
        packages = [
          devMcp
          pkgs.openssh
          pkgs.python314
          pkgs.coreutils
          pkgs.docker-client
          pkgs.gnutar
          pkgs.cargo-audit
        ];
      };
      # Just the pinned toolchain (cargo, rustc, clippy, rustfmt), for CI jobs
      # that run cargo directly. The default shell also builds Estus itself,
      # for the dev MCP wrapper.
      devShells.lint = craneLib.devShell { };
      # Optional tooling only; normal builds/checks retain their stable toolchain.
      devShells.fuzz = fuzzLib.devShell {
        packages = [ pkgs.cargo-fuzz pkgs.clang ];
        CC = "${pkgs.clang}/bin/clang";
        CXX = "${pkgs.clang}/bin/clang++";
      };
    };
}
