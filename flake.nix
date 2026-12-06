{
  description = "A stdio MCP server using OpenSSH";

  # Used when this flake is the one you run, e.g. `nix run github:aw1cks/estus`,
  # and only if you accept it. Flakes used as inputs cannot set substituters;
  # see docs/clients.md#home-manager. Keep in sync with `binaryCache` in nix/ci.nix.
  nixConfig = {
    extra-substituters = [ "https://aw1cks-estus.cachix.org" ];
    extra-trusted-public-keys = [ "aw1cks-estus.cachix.org-1:J4jI1cSMiSkNNjHbyA1wyavdwMeqT2EHAwuboKZ/jNk=" ];
  };

  # Only what a flake that uses Estus as an input needs. Development and CI
  # inputs are in nix/dev/flake.nix; see `partitions` below.
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    crane.url = "github:ipetkov/crane";
    flake-parts = {
      url = "github:hercules-ci/flake-parts";
      inputs.nixpkgs-lib.follows = "nixpkgs";
    };
  };

  outputs = inputs: inputs.flake-parts.lib.mkFlake { inherit inputs; } {
    imports = [
      inputs.flake-parts.flakeModules.partitions
      ./nix/flake/packages.nix
      ./nix/flake/overlays.nix
      ./nix/flake/modules.nix
    ];

    # Checks, dev shells, apps and the development builds (`legacyPackages`)
    # come from the `dev` partition, which adds the inputs locked in
    # nix/dev/flake.lock. Consumers' lock files never include them.
    partitionedAttrs = {
      apps = "dev";
      checks = "dev";
      devShells = "dev";
      legacyPackages = "dev";
    };
    partitions.dev = {
      extraInputsFlake = ./nix/dev;
      module.imports = [
        ./nix/ci.nix
        ./nix/flake/dev-packages.nix
        ./nix/flake/acceptance.nix
        ./nix/flake/checks.nix
        ./nix/flake/devshells.nix
        ./nix/flake/release.nix
      ];
    };

    systems = [
      "aarch64-darwin"
      "aarch64-linux"
      "x86_64-linux"
    ];

  };
}
