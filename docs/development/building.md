# Building from source

Use this guide to build Estus from a checkout or run the development MCP server. Run the commands from the repository root.

## Build with Cargo

Use Rust 1.88 or later and a host C toolchain for linking. Have OpenSSH on `PATH` when you run Estus against a target.

```sh
cargo build --release --locked
./target/release/estus --help
```

The package is named `estus-mcp` (the name `estus` is taken on crates.io), while the library, the program and the PyPI project are all `estus`. In a Cargo command that names the package, such as `cargo install --path .` or `cargo build -p`, use `estus-mcp`.

`build.rs` embeds the contents of `catalog/` in the binary, so editing a catalog file rebuilds it, and `estus catalog install` can write that copy to disk. Binaries under `target/` find the repository's own `catalog/` automatically (the two directories above `target/<profile>/`), so a development build needs no install step. Anywhere else, a bare binary needs `estus catalog install` once; see the [catalog guide](../catalog.md#install-the-catalog).

## Build with Nix

With flakes enabled, run the checkout's default build, or the build that also ships an Ansible bundle:

```sh
nix run . -- --help
nix run .#automation -- --help
```

The native packages put Nix-provided OpenSSH first on `PATH`. `.#automation` wraps the default build with a prebuilt [Ansible bundle](../ansible-bundles.md). `nix flake check` checks that the crate and every test target compile with the minimum supported Rust version (MSRV, `rust-version` in `Cargo.toml`); the tests run on the default toolchain only. Use `nix develop` for a shell with the build and test tools. Nix only sees files included in the Git checkout: add new source files to Git before building the flake.

`flake.nix` declares only the inputs that the published packages, the overlay and the Home Manager module need, so a flake that uses Estus as an input locks nothing else. Checks, dev shells, apps and the development builds such as `.#wheel` and `.#coverage` (the flake's `legacyPackages`) come from a flake-parts partition that adds the inputs in `nix/dev/flake.nix` (`rust-overlay`, `advisory-db`, and `home-manager` for the module's checks), locked in `nix/dev/flake.lock`. Run `nix flake update` in `nix/dev` to update those. Don't give an input there the name of one in `flake.nix`: inside the partition it would replace that input, and the development builds would stop matching the cached packages.

## Run the development MCP server

```sh
nix run --no-write-lock-file .#dev-mcp
```

The tracked `.omp/mcp.json` starts this app with a 630-second client timeout, enough for the default `max_timeout_secs`. Without extra arguments the wrapper clears inherited Estus config and path overrides, pins the prebuilt bundle, and starts Estus with `--workstation` and no config. Run it directly if you need to see startup diagnostics on stderr.

This app exposes the catalog's ordinary workstation overlays, such as `inspect_journal`, through your ordinary SSH identity. It leaves named-authority overlays hidden in this default setup. For those overlays, use a reviewed workstation config with a matching [authority](../concepts.md#authority) or an explicit unrestricted root sudo route. Use a [headless config](../configuration.md) instead when testing a fixed target policy.

## Keep build outputs separate

Use `--out-link` for Nix builds you want to keep. Create the parent directory first:

```sh
mkdir -p nix/result/native
nix build . --out-link nix/result/native/default
```

| Link | Output |
| --- | --- |
| `nix/result/native/default` | Default native package |
| `nix/result/wheel/<system>` | Portable wheel |
| `nix/result/fixtures/<name>` | Fixture artifact |
| `nix/result/acceptance/<name>` | Acceptance package |

Git ignores `nix/result/`. Keep mutable disks, keys, private configs and logs under `target/estus-dev/`, and distributions under `dist/`.
