{ pkgs, craneLib, commonArgs, depsArgs }:
let
  controllerTestPrograms = [ pkgs.bash pkgs.coreutils ]
    ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.procps ];
  # The release dependency build serves the package and the lints. It keeps
  # `cargo check --all-targets`, which Clippy reuses for the dev-dependencies,
  # and skips the release build of them: the tests are built once, in the dev
  # profile, below.
  cargoArtifacts = craneLib.buildDepsOnly (commonArgs // depsArgs // {
    doCheck = false;
    cargoCheckExtraArgs = "--all-targets";
  });
  package = craneLib.buildPackage (commonArgs // {
    inherit cargoArtifacts;
    # The tests run once, in `tests`, not again in a release build.
    doCheck = false;
    nativeBuildInputs = [ pkgs.makeWrapper pkgs.jq ];
    postInstall = ''
      catalog="$out/share/estus/catalog"
      mkdir -p "$catalog/payloads"
      install -m644 catalog/catalog.json "$catalog/catalog.json"
      for entry in catalog/*; do
        base=$(basename "$entry")
        case "$base" in
          catalog.json|payloads) ;;
          *.toml)
            tool="''${base%.toml}"
            if ! jq -e --arg name "$tool" '.tools | has($name)' catalog/catalog.json >/dev/null; then
              echo "unexpected catalog definition: $entry" >&2
              exit 1
            fi
            ;;
          *)
            echo "unexpected catalog entry: $entry" >&2
            exit 1
            ;;
        esac
      done
      if [ -d "catalog/payloads" ]; then
        for dir in "catalog/payloads"/*; do
          [ -e "$dir" ] || continue
          name=$(basename "$dir")
          if [ -L "$dir" ] || [ ! -d "$dir" ] || \
             ! jq -e --arg name "$name" --arg path "payloads/$name" \
               '.tools[$name] | .executor.kind == "native_payload" and .executor.path == $path' catalog/catalog.json >/dev/null; then
            echo "unexpected catalog asset directory: $dir" >&2
            exit 1
          fi
        done
      fi
      for name in $(jq -r '.tools | keys[]' catalog/catalog.json); do
        install -m644 "catalog/$name.toml" "$catalog/$name.toml"
        assets=$(jq -r --arg name "$name" '.tools[$name].executor.path // empty' catalog/catalog.json)
        if [ -z "$assets" ]; then continue; fi
        while IFS= read -r source; do
          relative="''${source#catalog/}"
          sub="''${relative#"$assets"/}"
          case "$sub" in
            __pycache__|__pycache__/*|*/__pycache__|*/__pycache__/*|*.pyc|*.pyo) continue ;;
          esac
          if [ -L "$source" ]; then
            echo "symlink in catalog source: $source" >&2
            exit 1
          fi
          if [ -d "$source" ]; then continue; fi
          if [ ! -f "$source" ]; then
            echo "unexpected non-regular catalog asset: $source" >&2
            exit 1
          fi
          case "$source" in
            *.yml|*.yaml|*.py|*.json|*.toml) ;;
            *)
              echo "unexpected catalog asset extension: $source" >&2
              exit 1
              ;;
          esac
          mkdir -p "$catalog/$(dirname "$relative")"
          install -m644 "$source" "$catalog/$relative"
        done < <(find "catalog/$assets" -mindepth 1)
      done
    '';
    postFixup = ''
      wrapProgram "$out/bin/estus" \
        --prefix PATH : ${pkgs.lib.makeBinPath [ pkgs.openssh ]} \
        --set ESTUS_CATALOG_ROOT "$out/share/estus/catalog"
    '';
  });
  # Tests are built once, in the dev profile: it compiles in a fraction of the
  # release profile's time. Debug info is off, which makes the build and the
  # artifacts smaller; backtraces keep function names, not line numbers. Both
  # builds below and their shared dependency build take these arguments, so the
  # dependencies compile once.
  testArgs = {
    CARGO_PROFILE = "dev";
    CARGO_PROFILE_DEV_DEBUG = "0";
  };
  # Only what the tests link against: no `cargo check` pass, which only
  # Clippy needs, and no release build.
  testCargoArtifacts = craneLib.buildDepsOnly (commonArgs // depsArgs // testArgs // {
    doCheck = false;
    buildPhaseCargoCommand = "cargoWithProfile test --locked --no-run";
  });
  # Builds the test target `name`, with whatever else `targets` selects, and
  # installs its executable to `$out/libexec/<name>`.
  mkTests = { pnameSuffix, name, targets, doCheck, nativeCheckInputs ? [ ], checkPhaseCargoCommand ? "" }:
    craneLib.mkCargoDerivation (commonArgs // testArgs // {
      inherit pnameSuffix doCheck nativeCheckInputs checkPhaseCargoCommand;
      cargoArtifacts = testCargoArtifacts;
      doInstallCargoArtifacts = false;
      nativeBuildInputs = [ pkgs.jq pkgs.cargo-nextest ];
      buildPhaseCargoCommand = ''
        cargoWithProfile test --locked --no-run ${targets} \
          --message-format=json-render-diagnostics > test-artifacts.json
      '';
      installPhaseCommand = ''
        mkdir -p "$out/libexec"
        executable=$(jq -ers '
          [.[] | select(.reason == "compiler-artifact" and .profile.test
            and .target.name == "${name}" and .executable != null)]
          | if length == 1 then .[0].executable
            else error("expected one compiled ${name} executable") end
        ' test-artifacts.json)
        install -m755 "$executable" "$out/libexec/${name}"
      '';
    });
  testTargets = "--lib --bins --test it";
  # Every test but the catalog guest suites. The check phase runs the ones that
  # aren't ignored, one process each; `$out/libexec/it` is the same executable
  # for the acceptance apps, which run the ignored ones. Nextest, not
  # `cargo test`, so that a hung test is killed and the tests run in parallel
  # across binaries as well as within them.
  tests = mkTests {
    pnameSuffix = "-tests";
    name = "it";
    targets = testTargets;
    doCheck = true;
    # Parser and shim tests use isolated stdlib Python, not Ansible.
    nativeCheckInputs = controllerTestPrograms ++ [ pkgs.openssh pkgs.python314 ];
    # Against the release binary, not one built here: an unoptimised server
    # takes seconds over each of the 16 MiB wire-limit cases, past their
    # per-response deadlines. The binary wrapProgram wrapped, as cargo would
    # build it: some tests copy it elsewhere, and the wrapper's
    # ESTUS_CATALOG_ROOT would follow it.
    checkPhaseCargoCommand = ''
      export ESTUS_TEST_BINARY=${package}/bin/.estus-wrapped
      cargo nextest run --cargo-profile "$CARGO_PROFILE" --locked ${testTargets} \
        --config-file ${../../.config/nextest.toml} --profile nix
    '';
  };
  # The catalog guest suites need EFI-booted VMs, so they stay out of `tests`
  # and every check; only their acceptance apps build and run them.
  catalogTests = mkTests {
    pnameSuffix = "-catalog-tests";
    name = "catalog";
    targets = "--test catalog";
    doCheck = false;
  };
  acceptance = import ../tests/ssh/ssh-acceptance.nix {
    inherit pkgs package tests controllerTestPrograms;
  };
  # `cargo build --timings` of the release binary from scratch, dependencies
  # included: cargo-timing.html (timeline and concurrency) and summary.md (the
  # slowest units), for the CI job summary.
  buildTimings = craneLib.mkCargoDerivation (commonArgs // {
    pname = "estus-build-timings";
    cargoArtifacts = null;
    doCheck = false;
    nativeBuildInputs = [ pkgs.python3 ];
    buildPhaseCargoCommand = "cargo build --release --locked --timings";
    installPhaseCommand = ''
      mkdir -p "$out"
      install -m644 target/cargo-timings/cargo-timing.html "$out/"
      python3 ${../../scripts/build-timings-summary.py} "$out/cargo-timing.html" > "$out/summary.md"
    '';
  });
in
{
  inherit cargoArtifacts package tests testCargoArtifacts catalogTests acceptance buildTimings controllerTestPrograms;
}