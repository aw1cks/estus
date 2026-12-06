{ inputs, ... }:
{
  # Development and CI builds, in the `dev` partition. They are
  # `legacyPackages`, not `packages`, because `packages` comes from the default
  # partition; `nix build .#msrv` and `nix run .#ssh-native-msrv` find them
  # there all the same.
  perSystem = { pkgs, estusBuild, ... }:
    let
      sourceRoot = ../..;
      inherit (estusBuild) craneLib commonArgs defaultBuild withAutomation package acceptance buildTimings;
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
      msrvBuild = import ../packages/rust-build.nix {
        inherit pkgs;
        craneLib = msrvLib;
        commonArgs = commonArgs // { preBuild = "rustc --version"; };
        cargoTestExtraArgs = "--all-targets";
      };
      coverage = import ../packages/coverage.nix {
        inherit pkgs commonArgs;
        craneLib = coverageLib;
        inherit (defaultBuild) controllerTestPrograms;
      };
      wheel = import ../packages/wheel.nix { inherit pkgs sourceRoot; craneLib = msrvLib; };
      cargoVendor = msrvLib.vendorCargoDeps commonArgs;
      automationMsrv = withAutomation msrvBuild.package;
      catalogVm = import ../tests/catalog/catalog-vm.nix { inherit inputs sourceRoot; hostPkgs = pkgs; };
      catalogLabVm = import ../tests/catalog/catalog-vm.nix { inherit inputs sourceRoot; hostPkgs = pkgs; lab = true; };
    in
    {
      _module.args.estusDev = {
        inherit fuzzLib msrvBuild msrvToolchain cargoVendor wheel automationMsrv catalogVm catalogLabVm;
      };
      legacyPackages = {
        msrv = msrvBuild.package;
        ssh-acceptance = acceptance;
        ssh-acceptance-msrv = msrvBuild.acceptance;
        inherit wheel coverage;
        build-timings = buildTimings;
        automation-msrv = automationMsrv;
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
      apps.automation-msrv = {
        type = "app";
        program = "${automationMsrv}/bin/estus";
      };
    };
}
