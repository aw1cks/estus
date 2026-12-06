{ ... }:
{
  perSystem = { pkgs, estusBuild, estusDev, ... }:
    let
      inherit (estusBuild) package acceptance automationRuntime directModuleBundle automation commonArgs;
      inherit (estusDev) msrvToolchain cargoVendor wheel catalogVm catalogLabVm;
      inherit (import ../tests/libtest.nix { inherit pkgs; }) mkTestScript;
      runExactTest = { name, harness, scenario, extraFlags ? [ "--nocapture" ], extraSetup ? "" }:
        mkTestScript {
          inherit name harness extraSetup;
          exactScenario = scenario;
          listArgs = [ "--ignored" "--exact" scenario ];
          runArgs = [ "--ignored" "--exact" scenario ] ++ extraFlags;
        };
      runFilteredTest = { name, harness, listArgs, runArgs }:
        mkTestScript {
          inherit name harness listArgs runArgs;
        };
      wheelFlags = [
        "--ignored"
        "--skip"
        "source_distribution_roundtrip_preserves_manifest_selected_assets"
      ];
      wheelRunner = runFilteredTest {
        name = "wheel-acceptance";
        harness = "${acceptance}/libexec/wheel";
        listArgs = wheelFlags;
        runArgs = wheelFlags ++ [ "--nocapture" "--test-threads=1" ];
      };
      wheelAcceptance = pkgs.runCommand "estus-wheel-acceptance" {
        nativeBuildInputs = [ pkgs.makeWrapper ];
      } ''
        mkdir -p "$out/bin"
        makeWrapper ${wheelRunner} "$out/bin/wheel-acceptance" \
          --set ESTUS_TEST_WHEEL ${wheel}/${wheel.wheelName} \
          --set ESTUS_TEST_STDIO_PROTOCOL ${acceptance}/libexec/stdio_protocol \
          --set ESTUS_TEST_STDIO_CATALOG ${acceptance}/libexec/stdio_catalog \
          --set ESTUS_TEST_STDIO_FILES ${acceptance}/libexec/stdio_files \
          --set ESTUS_TEST_STDIO_OUTPUT ${acceptance}/libexec/stdio_output \
          --set ESTUS_TEST_STDIO_EXEC ${acceptance}/libexec/stdio_exec \
          --set ESTUS_TEST_STDIO_POLICY ${acceptance}/libexec/stdio_policy \
          --set ESTUS_TEST_STDIO_TOOLS ${acceptance}/libexec/stdio_tools \
          --set ESTUS_TEST_STDIO_CONTROLLER ${acceptance}/libexec/stdio_controller \
          --set ESTUS_TEST_CONTROLLER_SUITE ${acceptance}/libexec/controller \
          --set ESTUS_TEST_BINARY ${package}/bin/estus \
          --set ESTUS_TEST_ANSIBLE_BUNDLE ${directModuleBundle} \
          --set ESTUS_TEST_CATALOG_ASSETS ${package}/share/estus/catalog \
          --prefix PATH : ${pkgs.lib.makeBinPath (
            [ pkgs.uv pkgs.openssh pkgs.coreutils pkgs.bash pkgs.unzip pkgs.llvmPackages.llvm ]
            ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.procps ]
          )}
      '';
      sourceArchive = pkgs.runCommand "estus-source-archive.tar.gz" {
        nativeBuildInputs = [ pkgs.gnutar pkgs.gzip ];
      } ''
        tar --mode='u+w' -czf "$out" -C ${wheel.wheelSrc} .
      '';
      sdistRunner = runExactTest {
        name = "sdist-acceptance";
        harness = "${acceptance}/libexec/wheel";
        scenario = "source_distribution_roundtrip_preserves_manifest_selected_assets";
        extraFlags = [ "--nocapture" "--test-threads=1" ];
        extraSetup = ''
          ESTUS_CLEANUP_DIR=$(${pkgs.coreutils}/bin/mktemp -d)
          export ESTUS_CLEANUP_DIR
          export CARGO_HOME="$ESTUS_CLEANUP_DIR"
          export CARGO_NET_OFFLINE=true
          ${pkgs.coreutils}/bin/install -m600 ${cargoVendor}/config.toml "$CARGO_HOME/config.toml"
        '';
      };
      # Builds the source archive with the MSRV toolchain, the oldest compiler
      # the archive promises to support.
      sdistAcceptance = pkgs.runCommand "estus-sdist-acceptance" {
        nativeBuildInputs = [ pkgs.makeWrapper ];
      } ''
        mkdir -p "$out/bin"
        makeWrapper ${sdistRunner} "$out/bin/sdist-acceptance" \
          --set ESTUS_TEST_SOURCE_ARCHIVE ${sourceArchive} \
          --set ESTUS_TEST_BUILD_PYTHON ${wheel.buildPython}/bin/python \
          --set ESTUS_TEST_NATIVE_CATALOG ${package}/share/estus/catalog \
          --set ESTUS_TEST_WHEEL ${wheel}/${wheel.wheelName} \
          --set ESTUS_TEST_STDIO_PROTOCOL ${acceptance}/libexec/stdio_protocol \
          --set ESTUS_TEST_STDIO_CATALOG ${acceptance}/libexec/stdio_catalog \
          --set ESTUS_TEST_STDIO_FILES ${acceptance}/libexec/stdio_files \
          --set ESTUS_TEST_STDIO_OUTPUT ${acceptance}/libexec/stdio_output \
          --set ESTUS_TEST_STDIO_EXEC ${acceptance}/libexec/stdio_exec \
          --set ESTUS_TEST_STDIO_POLICY ${acceptance}/libexec/stdio_policy \
          --set ESTUS_TEST_STDIO_TOOLS ${acceptance}/libexec/stdio_tools \
          --set ESTUS_TEST_STDIO_CONTROLLER ${acceptance}/libexec/stdio_controller \
          --set ESTUS_TEST_CONTROLLER_SUITE ${acceptance}/libexec/controller \
          --set ESTUS_TEST_BINARY ${package}/bin/estus \
          --set ESTUS_TEST_ANSIBLE_BUNDLE ${directModuleBundle} \
          --set ESTUS_TEST_CATALOG_ASSETS ${package}/share/estus/catalog \
          --prefix PATH : ${pkgs.lib.makeBinPath (
            [ pkgs.uv pkgs.openssh pkgs.coreutils pkgs.bash pkgs.unzip pkgs.llvmPackages.llvm
              pkgs.gnutar pkgs.gzip msrvToolchain pkgs.stdenv.cc ]
            ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.procps ]
          )} \
          ${pkgs.lib.optionalString pkgs.stdenv.hostPlatform.isDarwin
            # Rust links -liconv on Darwin. The cc wrapper only finds it inside a
            # Nix build environment, and this test builds the sdist outside one.
            "--prefix LIBRARY_PATH : ${pkgs.libiconv}/lib"}
      '';
      bundleAcceptance = pkgs.runCommand "estus-bundle-acceptance" {
        nativeBuildInputs = [ pkgs.makeWrapper ];
      } ''
        mkdir -p "$out/bin"
        makeWrapper ${acceptance}/libexec/bundle_cli "$out/bin/bundle-acceptance" \
          --set ESTUS_TEST_BINARY ${package}/bin/estus \
          --set ESTUS_TEST_AUTOMATION_BINARY ${automation}/bin/estus \
          --set ESTUS_TEST_ANSIBLE_PYTHON ${automationRuntime}/bin/python3 \
          --set ESTUS_TEST_ANSIBLE_BUNDLE ${directModuleBundle} \
          --set ANSIBLE_COLLECTIONS_PATH ${automationRuntime}/collections \
          --prefix PATH : ${pkgs.lib.makeBinPath [ pkgs.openssh pkgs.coreutils ]} \
          --add-flags '--include-ignored --nocapture --test-threads=2'
      '';
      catalogAcceptance = pkgs.runCommand "estus-catalog-acceptance" {
        nativeBuildInputs = [ pkgs.makeWrapper ];
      } ''
        mkdir -p "$out/bin"
        makeWrapper ${acceptance}/libexec/catalog "$out/bin/catalog-acceptance" \
          --set ESTUS_TEST_BINARY ${package}/bin/estus \
          --set ESTUS_TEST_ANSIBLE_BUNDLE ${directModuleBundle} \
          --set ESTUS_TEST_CATALOG_ASSETS ${commonArgs.src}/catalog \
          --set ESTUS_TEST_CATALOG_VM ${catalogVm}/bin/catalog-guest \
          --set ESTUS_TEST_CATALOG_LAB_VM ${catalogLabVm}/bin/catalog-lab-guest \
          --prefix PATH : ${pkgs.lib.makeBinPath ([ pkgs.openssh pkgs.coreutils ]
            ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.procps ])} \
          --add-flags '--ignored --nocapture --test-threads=2'
      '';
      workflowCatalogRunner = runFilteredTest {
        name = "workflow-catalog-acceptance";
        harness = "${acceptance}/libexec/catalog";
        listArgs = [ "--ignored" "workflows::" ];
        runArgs = [ "--ignored" "--nocapture" "--test-threads=2" "workflows::" ];
      };
      workflowCatalogAcceptance = pkgs.runCommand "estus-workflow-catalog-acceptance" {
        nativeBuildInputs = [ pkgs.makeWrapper ];
      } ''
        mkdir -p "$out/bin"
        makeWrapper ${workflowCatalogRunner} "$out/bin/workflow-catalog-acceptance" \
          --set ESTUS_TEST_BINARY ${package}/bin/estus \
          --set ESTUS_TEST_ANSIBLE_BUNDLE ${directModuleBundle} \
          --set ESTUS_TEST_CATALOG_ASSETS ${commonArgs.src}/catalog \
          --set ESTUS_TEST_CATALOG_VM ${catalogVm}/bin/catalog-guest \
          --set ESTUS_TEST_CATALOG_LAB_VM ${catalogLabVm}/bin/catalog-lab-guest \
          --prefix PATH : ${pkgs.lib.makeBinPath ([ pkgs.openssh pkgs.coreutils ]
            ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.procps ])}
      '';
      workflowFilesRunner = runExactTest {
        name = "workflow-files-acceptance";
        harness = "${acceptance}/libexec/deployment_boundary";
        scenario = "configuration_replacement_workflow";
      };
      workflowFilesAcceptance = pkgs.runCommand "estus-workflow-files-acceptance" {
        nativeBuildInputs = [ pkgs.makeWrapper ];
      } ''
        mkdir -p "$out/bin"
        makeWrapper ${workflowFilesRunner} "$out/bin/workflow-files-acceptance" \
          --set ESTUS_TEST_BINARY ${package}/bin/estus \
          --prefix PATH : ${pkgs.lib.makeBinPath [ pkgs.openssh pkgs.coreutils pkgs.bash pkgs.docker-client pkgs.gnutar ]}
      '';
      workflowAcceptance = pkgs.writeShellScriptBin "workflow-acceptance" ''
        set -eu
        ${workflowCatalogAcceptance}/bin/workflow-catalog-acceptance
        exec ${workflowFilesAcceptance}/bin/workflow-files-acceptance "$@"
      '';
      app = program: {
        type = "app";
        inherit program;
      };
    in
    {
      legacyPackages = {
        catalog-acceptance = catalogAcceptance;
        bundle-acceptance = bundleAcceptance;
        workflow-acceptance = workflowAcceptance;
      };
      apps = {
        catalog-acceptance = app "${catalogAcceptance}/bin/catalog-acceptance";
        workflow-acceptance = app "${workflowAcceptance}/bin/workflow-acceptance";
        workflow-catalog-acceptance = app "${workflowCatalogAcceptance}/bin/workflow-catalog-acceptance";
        workflow-files-acceptance = app "${workflowFilesAcceptance}/bin/workflow-files-acceptance";
        bundle-acceptance = app "${bundleAcceptance}/bin/bundle-acceptance";
        wheel-acceptance = app "${wheelAcceptance}/bin/wheel-acceptance";
        sdist-acceptance = app "${sdistAcceptance}/bin/sdist-acceptance";
      } // pkgs.lib.genAttrs [
        "ssh-baseline"
        "ssh-stdio"
        "ssh-native"
        "mkdir-acceptance"
        "rename-acceptance"
        "remove-file-acceptance"
        "remove-directory-acceptance"
        "replace-file-acceptance"
        "output-acceptance"
        "progress-acceptance"
        "controller-scripts"
        "doctor-acceptance"
      ] (name: app "${acceptance}/bin/${name}");
    };
}
