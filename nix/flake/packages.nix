{ inputs, ... }:
{
  # What a flake that uses Estus as an input needs. Development and CI builds
  # are in dev-packages.nix, in the `dev` partition, because they need inputs
  # consumers shouldn't have to lock.
  perSystem = { pkgs, ... }:
    let
      sourceRoot = ../..;
      native = import ../packages/estus.nix { inherit inputs pkgs sourceRoot; };
      inherit (native) automationRuntime directModuleBundle automation;
      inherit (native.defaultBuild) package;
    in
    {
      _module.args.estusBuild = {
        inherit (native) craneLib commonArgs depsArgs defaultBuild;
        inherit (native.defaultBuild) cargoArtifacts testCargoArtifacts tests catalogTests acceptance buildTimings;
        inherit package automationRuntime directModuleBundle automation;
      };
      packages = {
        default = package;
        automation-runtime = automationRuntime;
        direct-module-bundle = directModuleBundle;
        inherit automation;
        # One directory per agent skill, e.g. `${skills}/estus-sre`.
        skills = pkgs.runCommand "estus-skills" { } ''
          mkdir -p "$out"
          cp -r --no-preserve=mode ${../../skills}/. "$out"
        '';
      };
      apps.default = {
        type = "app";
        program = "${package}/bin/estus";
      };
      apps.automation = {
        type = "app";
        program = "${automation}/bin/estus";
      };
    };
}
