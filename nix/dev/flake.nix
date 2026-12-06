{
  # Inputs that only development and CI outputs need: checks, dev shells, apps
  # and `legacyPackages`. flake.nix adds them to its `dev` partition, so a flake
  # that uses Estus as an input never locks them. Nix doesn't call this flake's
  # outputs; it only reads its inputs and nix/dev/flake.lock.
  #
  # Don't add an input named after one in flake.nix (nixpkgs, crane,
  # flake-parts): it would replace that input inside the partition, and the dev
  # builds would stop matching the cached packages.
  description = "Development inputs for Estus";

  inputs = {
    rust-overlay.url = "github:oxalica/rust-overlay";
    advisory-db = {
      url = "github:rustsec/advisory-db";
      flake = false;
    };
    # For the Home Manager module's checks, which need `programs.mcp` (26.05).
    # A release branch matching flake.nix's nixpkgs; when nixpkgs moves to the
    # next release, Home Manager's version-mismatch warning says to move this.
    home-manager.url = "github:nix-community/home-manager/release-26.11";
  };

  outputs = _: { };
}
