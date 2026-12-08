# The OMP approval-guard extension, `$out/estus-approval-guard.ts`, with the
# values it can't discover at runtime baked in. A value left null keeps its
# `@...@` placeholder, which the extension reads as "not baked": it then falls
# back to its environment variable, then its default (see the extension's
# header). Overridable, so the Home Manager module bakes in its own package,
# config path and server name:
#   omp-extension.override { estus = ...; estusConfig = "..."; serverName = "..."; }
{ pkgs, sourceRoot }:
pkgs.lib.makeOverridable (
  { estus
  , estusConfig ? null
  , serverName ? null
  }:
  let
    inherit (pkgs) lib;
    # The values land inside a TypeScript string literal.
    literal = name: value:
      assert lib.assertMsg (!(lib.hasInfix "\"" value || lib.hasInfix "\\" value || lib.hasInfix "\n" value))
        "omp-extension: ${name} must not contain a quote, backslash or newline: ${value}";
      value;
    substitutions =
      [ [ "@estusBin@" (literal "estusBin" "${estus}/bin/estus") ] ]
      ++ lib.optional (estusConfig != null) [ "@estusConfig@" (literal "estusConfig" estusConfig) ]
      ++ lib.optional (serverName != null) [ "@serverName@" (literal "serverName" serverName) ];
  in
  pkgs.runCommand "estus-omp-extension" { } ''
    mkdir -p "$out"
    # --replace-fail: a placeholder the source no longer has fails the build
    # instead of shipping an extension that ignores the value.
    substitute ${sourceRoot + "/clients/omp/estus-approval-guard.ts"} "$out/estus-approval-guard.ts" \
      ${lib.concatMapStringsSep " \\\n  " (s: "--replace-fail ${lib.escapeShellArg (builtins.elemAt s 0)} ${lib.escapeShellArg (builtins.elemAt s 1)}") substitutions}
  ''
)
