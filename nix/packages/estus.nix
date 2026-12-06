# The native Estus build against one package set. The flake's own packages and
# `overlays.default` both come from here, so an overlay user builds exactly
# what CI builds, only on their nixpkgs.
{ inputs, pkgs, sourceRoot }:
let
  craneLib = inputs.crane.mkLib pkgs;
  commonArgs = {
    src = pkgs.lib.cleanSourceWith {
      src = sourceRoot;
      # Filters keep every directory, even one left empty, so name the ones
      # that hold nothing a build reads.
      filter = path: type:
        path != "${toString sourceRoot}/fuzz"
        && path != "${toString sourceRoot}/nix/dev"
        && path != "${toString sourceRoot}/nix/result"
        && !pkgs.lib.hasPrefix "${toString sourceRoot}/nix/result/" path
        && (craneLib.filterCargoSources path type
          || (pkgs.lib.hasPrefix "${toString sourceRoot}/src/" path
            && pkgs.lib.hasSuffix ".py" path)
          || pkgs.lib.hasPrefix "${toString sourceRoot}/examples/" path
          || pkgs.lib.hasPrefix "${toString sourceRoot}/catalog/" path
          || path == "${toString sourceRoot}/skills/estus-sre/SKILL.md"
          || path == "${toString sourceRoot}/pyproject.toml"
          || path == "${toString sourceRoot}/python/estus/__init__.py"
          || path == "${toString sourceRoot}/python/estus/_windows.py"
          || path == "${toString sourceRoot}/setup.py"
          || pkgs.lib.hasPrefix "${toString sourceRoot}/tests/fixtures/catalog/" path);
    };
    strictDeps = true;
    doCheck = true;
  };
  # Arguments for every buildDepsOnly, given after commonArgs. Cargo's
  # dependency builds don't depend on the crate's own version, so keep that
  # version out of the derivation too: a release commit then reuses the
  # dependency build its parent cached. crane builds the dummy source from the
  # parsed Cargo.toml, so dropping `package.version` there leaves Cargo's
  # default, 0.0.0; the crate's own Cargo.lock entry gets the same version, and
  # the lock is rewritten at evaluation time, without the source's context.
  # The explicit vendor directory, pname and version stop crane from reading
  # the dummy source at evaluation time; crane ignores `src` once given
  # `dummySrc`.
  depsArgs =
    let
      version = (builtins.fromTOML (builtins.readFile (sourceRoot + "/Cargo.toml"))).package.version;
      entry = v: "name = \"estus-mcp\"\nversion = \"${v}\"\n";
      lock = builtins.unsafeDiscardStringContext (builtins.readFile (sourceRoot + "/Cargo.lock"));
      neutralLock = builtins.replaceStrings [ (entry version) ] [ (entry "0.0.0") ] lock;
    in
    assert pkgs.lib.assertMsg (neutralLock != lock) "Cargo.lock has no estus-mcp ${version} entry";
    {
      src = null;
      pname = "estus-mcp";
      version = "0";
      cargoVendorDir = craneLib.vendorCargoDeps { inherit (commonArgs) src; };
      dummySrc = craneLib.mkDummySrc {
        src = pkgs.lib.cleanSourceWith {
          inherit (commonArgs) src;
          filter = path: _type: baseNameOf path != "Cargo.lock";
        };
        cargoLock = builtins.toFile "Cargo.lock" neutralLock;
        cleanCargoTomlFilter = path:
          path != [ "package" "version" ] && craneLib.filters.cargoTomlDefault path;
      };
    };
  defaultBuild = import ./rust-build.nix { inherit pkgs craneLib commonArgs depsArgs; };
  automationRuntime = import ./automation-runtime.nix { inherit pkgs sourceRoot; };
  directModuleBundle = import ./direct-module-bundle.nix { inherit pkgs sourceRoot automationRuntime; };
  withAutomation = native: pkgs.runCommand "estus-automation-${native.version}" {
    nativeBuildInputs = [ pkgs.makeWrapper ];
    meta.mainProgram = "estus";
  } ''
    mkdir -p "$out/bin"
    makeWrapper ${native}/bin/estus "$out/bin/estus" \
      --set ESTUS_ANSIBLE_BUNDLE ${directModuleBundle}
  '';
in
{
  inherit craneLib commonArgs depsArgs defaultBuild automationRuntime directModuleBundle;
  automation = withAutomation defaultBuild.package;
}
