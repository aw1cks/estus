{ inputs, ... }:
{
  # Development and CI builds, in the `dev` partition. They are
  # `legacyPackages`, not `packages`, because `packages` comes from the default
  # partition; `nix build .#wheel` and `nix run .#ssh-native` find them there
  # all the same.
  perSystem = { pkgs, estusBuild, ... }:
    let
      sourceRoot = ../..;
      inherit (estusBuild) craneLib commonArgs depsArgs defaultBuild package acceptance buildTimings;
      msrvToolchain = (pkgs.extend inputs.rust-overlay.overlays.default).rust-bin.stable."1.88.0".minimal;
      msrvLib = craneLib.overrideToolchain msrvToolchain;
      fuzzLib = craneLib.overrideToolchain (p:
        (p.extend inputs.rust-overlay.overlays.default).rust-bin.nightly."2026-11-10".default.override {
          extensions = [ "rust-src" ];
        }
      );
      # Coverage needs an official toolchain with llvm-tools; see coverage.nix.
      coverageLib = craneLib.overrideToolchain (p:
        (p.extend inputs.rust-overlay.overlays.default).rust-bin.stable.latest.minimal.override {
          extensions = [ "llvm-tools-preview" ];
        }
      );
      # The MSRV promise is that the crate and every test target compile; the
      # tests themselves run once, on the default toolchain.
      msrvCheckArgs = commonArgs // {
        preBuild = "rustc --version";
        buildPhaseCargoCommand = "cargoWithProfile check --locked --all-targets";
        doCheck = false;
      };
      msrvCheck = msrvLib.mkCargoDerivation (msrvCheckArgs // {
        pnameSuffix = "-msrv-check";
        cargoArtifacts = msrvLib.buildDepsOnly (msrvCheckArgs // depsArgs);
        doInstallCargoArtifacts = false;
        installPhaseCommand = "mkdir -p $out";
      });
      coverage = import ../packages/coverage.nix {
        inherit pkgs commonArgs depsArgs;
        craneLib = coverageLib;
        inherit (defaultBuild) controllerTestPrograms;
      };
      wheel = import ../packages/wheel.nix { inherit pkgs sourceRoot; craneLib = msrvLib; };
      cargoVendor = msrvLib.vendorCargoDeps commonArgs;
      catalogVm = import ../tests/catalog/catalog-vm.nix { inherit inputs sourceRoot; hostPkgs = pkgs; };
      catalogLabVm = import ../tests/catalog/catalog-vm.nix { inherit inputs sourceRoot; hostPkgs = pkgs; lab = true; };
    in
    {
      _module.args.estusDev = {
        inherit fuzzLib msrvCheck msrvToolchain cargoVendor wheel catalogVm catalogLabVm;
      };
      legacyPackages = {
        ssh-acceptance = acceptance;
        inherit wheel coverage;
        build-timings = buildTimings;
        catalog-vm = catalogVm;
        catalog-lab-vm = catalogLabVm;
      } // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        ssh-fixture-image = import ../tests/ssh/ssh-fixture.nix { inherit pkgs sourceRoot; };
        ssh-automation-fixture-image = import ../tests/ssh/ssh-fixture.nix {
          inherit pkgs sourceRoot;
          automation = true;
        };
        deployment-fixture-image = import ../tests/ssh/ssh-fixture.nix {
          inherit pkgs sourceRoot;
          servicePackage = package;
        };
      };
    };
}
