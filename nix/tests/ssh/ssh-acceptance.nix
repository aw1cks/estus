# The acceptance apps that need an SSH session or a container. Each runs the
# ignored tests of one part of `tests`' `it` suite, a module or a name prefix,
# against the installed package. Nothing compiles here.
#
# The ignored tests of the bundle and wheel modules need more inputs; their
# apps are in nix/flake/acceptance.nix.
{ pkgs, package, tests, controllerTestPrograms }:
let
  inherit (import ../libtest.nix { inherit pkgs; }) mkTestScript;
  sshTools = [ pkgs.openssh pkgs.coreutils ];
  # filters: libtest filters, all matched against `module::test` paths.
  # path: the programs the tests expect on PATH.
  apps = {
    ssh-native = {
      filters = [
        "ssh_local_exec::"
        "ssh_local_files::"
        "ssh_local_output::"
        "ssh_local_payload::"
        "ssh_local_quarantine::"
      ];
      path = sshTools ++ [ pkgs.python314 ];
    };
    mkdir-acceptance = {
      filters = [ "ssh_local_files::ssh_mkdir" ];
      path = sshTools;
    };
    rename-acceptance = {
      filters = [ "ssh_local_files::ssh_rename" ];
      path = sshTools;
    };
    remove-file-acceptance = {
      filters = [ "ssh_local_files::ssh_remove_file" ];
      path = sshTools;
    };
    remove-directory-acceptance = {
      filters = [ "ssh_local_files::ssh_remove_directory" ];
      path = sshTools;
    };
    replace-file-acceptance = {
      filters = [ "ssh_local_files::ssh_replace_file" ];
      path = sshTools;
    };
    output-acceptance = {
      filters = [ "ssh_local_output::" ];
      path = sshTools;
    };
    progress-acceptance = {
      filters = [ "progress::" ];
      path = sshTools;
    };
    doctor-acceptance = {
      filters = [ "doctor::" ];
      path = sshTools ++ [ pkgs.bash ];
    };
    ssh-baseline = {
      filters = [ "ssh_e2e::" ];
      path = [ pkgs.openssh pkgs.docker-client pkgs.coreutils pkgs.gnutar ];
    };
  }
  # Darwin's build sandbox hides the process table, so `tests` skips these
  # there. On Linux they have run in `tests` already and none is ignored.
  // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isDarwin {
    controller-scripts = {
      filters = [ "controller::" ];
      path = controllerTestPrograms;
    };
  };
  wrap = name: { filters, path }:
    let
      runner = mkTestScript {
        inherit name;
        harness = "${tests}/libexec/it";
        listArgs = [ "--ignored" ] ++ filters;
        runArgs = [ "--ignored" "--nocapture" "--test-threads=2" ] ++ filters;
      };
    in
    ''
      makeWrapper ${runner} "$out/bin/${name}" \
        --set ESTUS_TEST_BINARY ${package}/bin/estus \
        --prefix PATH : ${pkgs.lib.makeBinPath path}
    '';
in
pkgs.runCommand "estus-ssh-acceptance"
{
  nativeBuildInputs = [ pkgs.makeWrapper ];
  # The flake's apps, one per wrapper.
  passthru.appNames = builtins.attrNames apps;
} ''
  mkdir -p "$out/bin"
  ${pkgs.lib.concatStringsSep "\n" (pkgs.lib.mapAttrsToList wrap apps)}
''
