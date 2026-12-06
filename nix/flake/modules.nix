{ self, ... }:
{
  # Keyed so importing it twice (say, directly and through a shared module)
  # declares its options once. The key is this revision's source path: two
  # different Estus revisions still conflict instead of one silently winning.
  flake.homeModules.default = {
    _file = ../hm-module.nix;
    key = toString ../hm-module.nix;
    _class = "homeManager";
    imports = [ (import ../hm-module.nix self) ];
  };
}
