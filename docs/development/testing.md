# Testing

Use this guide to choose the smallest suite that exercises your change. Start with local tests; use [acceptance](acceptance.md) when you need a real SSH session, guest or installed package.

## Run local tests

Unit tests and the stdio protocol tests run without a network connection. The stdio suites launch the real server; they test how it handles requests without needing an SSH server. `nix develop` supplies the tools used by the broader local suite, including Python, OpenSSH and coreutils.

```sh
cargo test --locked --lib
cargo test --locked --test it -- stdio_
```

For changes to the Python bootstrap used by collectors, run its framing, execution and package prestate tests from the repository root:

```sh
python3 -I -m unittest discover -s src/native_payload -p 'test_bootstrap.py' -v
```

For the ethtool netlink library under `src/native_payload/libraries/`, run its tests (they need no kernel), and check that the generated spec matches the vendored YAML:

```sh
python3 -I -m unittest discover -s src/native_payload -p 'test_ethtool.py' -v
uvx --with pyyaml python scripts/gen-ethtool-spec.py --check
```

`test_ethtool_replay.py` replays recorded kernel replies from `src/native_payload/testdata/ethtool/` through the decoder, and checks the requests it sends; it runs on Linux and macOS.

## Pick a suite

The integration suites are modules of one test target, `it` (`tests/it/`); pick them with a filter, for example `cargo test --locked --test it -- stdio_policy::`. The catalog guest suites and the Windows suite are targets of their own. Tests that need extra setup are marked ignored; use the [acceptance apps](acceptance.md) rather than turning on all ignored tests at once.

| Module or target | What it exercises |
| --- | --- |
| `stdio_protocol` | MCP framing, lifecycle, malformed input and shutdown |
| `stdio_catalog`, `stdio_tools` | Discovery, schemas, resources and configured tool routes |
| `stdio_policy`, `stdio_auth` | Target and profile policy, preview gating, and offline `auth` decisions |
| `stdio_files`, `stdio_output`, `stdio_exec` | File and command validation, output handles and request budgets |
| `stdio_controller`, `controller` | Controller tool contract and local child process lifecycle |
| `catalog_cli`, `catalog_distribution` | Offline catalog discovery, export and asset validation |
| `payloads` | Python collector parsers and their result bounds |
| `bundle_cli` | Bundle inspection, verification and, with a pinned runtime, building and execution |
| `doctor`, `progress` | Diagnostics and progress notifications, including real process and transport tests |
| `ssh_local_exec`, `ssh_local_files`, `ssh_local_output`, `ssh_local_payload`, `ssh_local_quarantine` | Real loopback SSH, SFTP, output retention, collectors and write quarantine |
| `ssh_e2e`, `sftp_protocol`, `deployment_boundary` | Container-backed transport and the configuration-replacement workflow; `sftp_protocol` is network-free |
| `wheel` | Installed wheel behavior, portability and the source archive round-trip |
| `catalog` (target) | Operational catalog tools and workflows against disposable QEMU guests |
| `windows_e2e` (target) | Windows only: `estus.exe` over MCP stdio and Windows' own `ssh.exe` against a Linux target in WSL2 |

`nix flake check` builds the `it` target and the unit tests once, in the dev profile, and runs those that aren't ignored with nextest (`checks.tests`, nextest profile `nix`) against the release package. The acceptance apps run the ignored ones from that same build.

## Run a loopback SSH suite

Use a non-root local account with a POSIX-compatible login shell and permission to open loopback listeners. Run inside `nix develop`: the fixture checks that `sshd` comes from Nix, and some tests also need Nix coreutils or Python. Keep the runtime directory short and under your home. OpenSSH rejects writable ancestors, even a sticky `/tmp`.

```sh
nix develop --command bash -c '
  set -eu
  XDG_RUNTIME_DIR=$(mktemp -d "$HOME/.estus-test.XXXXXXXX")
  export XDG_RUNTIME_DIR
  trap '\''rm -rf -- "$XDG_RUNTIME_DIR"'\'' EXIT
  cargo test --locked --test it -- --ignored ssh_local_exec::
'
```

For container-backed tests, use a dedicated Docker-compatible Unix socket and the matching Nix-built fixture image. See [acceptance prerequisites](acceptance.md#fixture-and-runtime-inputs).

## Run the Windows suite

On Windows, from Git Bash, with WSL2 and a default distribution that has `openssh-server` and `python3`. `scripts/windows-e2e.sh` starts a private `sshd` in that distribution on `localhost:2222`, writes an OpenSSH config for `C:\Windows\System32\OpenSSH\ssh.exe`, and runs the command you give it with `ESTUS_E2E_SSH_CONFIG` pointing at that config:

```sh
bash scripts/windows-e2e.sh cargo test --locked --test windows_e2e -- --ignored --test-threads=1
```

The script needs root in the distribution, adds an `estus` account there and replaces `/srv/estus`. Use a disposable distribution.

## Catalog fixtures

`tests/fixtures/catalog/` holds fixture sources, captured observations and their provenance. `nix/tests/catalog/` builds the disposable guests and package repositories from them. Packages, indexes and VM disks are build outputs. The checked-in signing material is public and test-only; never trust it outside the fixture.
