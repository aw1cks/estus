# Estus

**Keep SSH in your hands.**

Estus is an [MCP](https://modelcontextprotocol.io) server that lets an AI agent
triage and operate Linux hosts over SSH, through structured, policy-gated tools
instead of a raw shell.

[![SSH baseline](https://github.com/aw1cks/estus/actions/workflows/ssh-baseline.yml/badge.svg?branch=main)](https://github.com/aw1cks/estus/actions/workflows/ssh-baseline.yml?query=branch%3Amain)
[![Coverage](https://codecov.io/gh/aw1cks/estus/graph/badge.svg)](https://app.codecov.io/gh/aw1cks/estus)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/aw1cks/estus/badge)](https://scorecard.dev/viewer/?uri=github.com/aw1cks/estus)
[![crates.io](https://img.shields.io/crates/v/estus-mcp)](https://crates.io/crates/estus-mcp)
[![PyPI](https://img.shields.io/pypi/v/estus)](https://pypi.org/project/estus/)
[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue)](LICENSE)

> **Status: pre-1.0.** Configuration format and tool schemas may change between
> releases. Read the [security model](docs/security.md) before pointing Estus at
> anything you care about.

## Why

Giving an agent `ssh` gives it a shell with all of your access, and "allow this
command?" prompts are hard to review. Estus sits in between. The agent calls
named tools with typed arguments, and you decide, per host, which tools exist
and what they can touch.

- **Tools, not shell strings.** `observe_memory`, `inspect_journal`,
  `change_systemd_unit`. Catalog tools take fixed, typed inputs and return
  structured results, so there are no flags or paths to smuggle in.
- **Ansible modules as tools.** Turn any module from an offline bundle into a
  typed tool of your own, with no playbooks. See
  [below](#ansible-modules-as-tools).
- **Policy per host.** Production can be read-only while staging may restart
  services. Rules combine by "strictest wins", so file order never weakens them.
- **Tiered for approvals.** Every tool is `observe`, `inspect`, `preview`,
  `change` or `exec`. Auto-approve reads; prompt for the rest.
- **Honest about failure.** If a change's acknowledgement is lost, Estus doesn't
  guess. It locks writes on that host and never retries. You reconcile, then
  unlock.
- **Your SSH, your credentials.** Estus runs your OpenSSH. It never sees, stores
  or asks for keys, and uses your host-key checking and `ProxyJump`. Targets
  need only `sshd` and `python3` (3.8+).

## How it works

<!-- An image, not Mermaid: PyPI and crates.io don't render Mermaid. The URL is
absolute so it resolves there too. Source: docs/images/how-it-works.svg. -->
![An agent or MCP client talks to estus over MCP on stdio; estus checks each call against your TOML policy and runs it on hosts such as web-1 and db-1 through your OpenSSH.](https://raw.githubusercontent.com/aw1cks/estus/main/docs/images/how-it-works.svg)

Your MCP client starts Estus as a local process. Estus validates each call
against your policy, runs it over SSH, and returns a structured result.

### An example

You ask: *"Is web-1 under memory pressure?"* The agent calls `observe_memory`:

```json
{"host": "web-1", "inputs": {}}
```

```json
{
  "data": {
    "status": "successful",
    "complete": true,
    "changed": false,
    "host": "web-1",
    "projection": {
      "status": "complete",
      "value": {
        "memory_bytes": {
          "mem_total_bytes": 33532788736,
          "mem_available_bytes": 32737964032,
          "swap_total_bytes": 1073733632,
          "swap_free_bytes": 1073733632
        },
        "vm_counters": { "oom_kill_events": 0, "swap_out_pages": 0 }
      }
    }
  },
  "error": null
}
```

*(Trimmed for length.)* The agent never wrote a shell command, and could not have
asked for anything outside this tool's schema.

### Tiers

| Tier | Meaning | Suggested approval |
| --- | --- | --- |
| `observe` | Read-only telemetry | allow |
| `inspect` | Sensitive reads (logs, files, processes) and active probes | ask |
| `preview` | "What would this change do?", read-only | ask |
| `change` | One mutation | ask |
| `exec` | Arbitrary remote execution | ask |

Estus ships a large catalog of reviewed tools (systemd, network, storage,
kernel, packages, logs and more) that you opt into by name or by preset. It also
has a few generic builtin tools for files and commands. They are off until you
enable them in `[capabilities]`: reading files, writing files, running commands
and sudo are separate switches. See [concepts](docs/concepts.md).

## Ansible modules as tools

Estus can run Ansible modules, compiled ahead of time into an offline bundle, as
typed tools. Some ship in the catalog, such as package changes with a check-mode
preview and diff. Or turn any module into a tool of your own: you choose the
inputs the agent may pass, fix every other argument, and pick which fields of
the result come back.

```toml
# fragment: the core of a custom tool
[tools.observe_path_stat]
execution = { kind = "ansible_module", module = "ansible.builtin.stat" }
input_map = { path = "path" }                           # all the agent supplies
fixed_args = { get_checksum = false, get_mime = false } # everything else is yours

[tools.observe_path_stat.result]
kind = "ansible_projection"
fields = { exists = ["stat", "exists"] }                # all that comes back
```

Nothing needs Ansible at run time, on the machine running Estus or on the
target; the target needs Python 3.9 or later for these tools. The agent can't
widen what the tool does, and its name sets its tier, so your approval rules
apply. A module does run as code on the target under the authority you pick, so
review it, and the bundle, like anything else you deploy. See [Ansible
bundles](docs/ansible-bundles.md) to build one and [Define your own Ansible
tool](docs/ansible-tools.md) for the full example.

## Install

**pip or uv.** Prebuilt wheels for Linux (x86_64 and aarch64, glibc or musl),
macOS (Apple silicon) and Windows (x64), for Python 3.8 and later:

```sh
uv tool install estus    # or: pipx install estus
estus --version
```

**Prebuilt binary.** Each [release](https://github.com/aw1cks/estus/releases) has
an archive per platform: a zip for Windows ([Running on Windows](docs/windows.md)),
a tarball elsewhere. Use `-gnu` on glibc 2.34 or later (RHEL 9, Ubuntu 22.04,
Debian 12) and `-musl`, a static build, on anything older or on Alpine:

```sh
curl -fsSL https://github.com/aw1cks/estus/releases/latest/download/estus-x86_64-unknown-linux-gnu.tar.gz | tar xz
./estus-x86_64-unknown-linux-gnu/bin/estus --version
```

The archive carries the tool catalog, and Estus finds it next to the binary.

**Cargo.** Needs Rust 1.88+. The crate is `estus-mcp`; it installs the `estus`
command. The catalog is built into the binary, so write it to disk once, next to
the binary, where Estus looks for it:

```sh
cargo install estus-mcp --locked
estus catalog install
```

After upgrading, run `estus catalog install --replace` to refresh it.

**Nix** (includes the tool catalog):

```sh
nix run github:aw1cks/estus -- --config /path/to/estus.toml
```

Use `github:aw1cks/estus#automation` instead for a build that also ships an
Ansible bundle.

**Home Manager** (needs a release with `programs.mcp`, 26.05 or later). The
flake exports a module that writes `estus.toml` for you, checks it at build
time and registers Estus in `programs.mcp.servers`:

```nix
{
  imports = [ inputs.estus.homeModules.default ];
  programs.estus = {
    enable = true;
    settings = {
      capabilities = { named = true; file_read = true; };
      selection.presets = [ "linux-health" ];
      targets.web-1.ssh_host = "web-1";
      automation.targets.web-1.destination = "web-1";
    };
  };
  programs.claude-code.enableMcpIntegration = true; # or opencode, codex, ...
}
```

See [Connecting a client](docs/clients.md#home-manager).

Estus needs OpenSSH on the machine that runs it. macOS and Linux are supported,
and Windows runs from a Cargo build with [a few differences](docs/windows.md);
targets are Linux. To build from source, see
[building from source](docs/development/building.md) and
[packaging](docs/development/packaging.md).

## Quick start

A config with one host, read-only:

```toml
mode = "headless"
capabilities = { named = true, file_read = true }

[selection]
presets = ["linux-health"]

[targets.web-1]
ssh_host = "web-1"                # a Host from your ssh config

[automation.targets.web-1]
destination = "web-1"
python = "/usr/bin/python3"
```

Check what it allows, without connecting anywhere:

```sh
estus --config estus.toml auth explain web-1
```

Then add it to your MCP client. For Claude Code:

```sh
claude mcp add estus -- estus --config /absolute/path/to/estus.toml
```

[Getting started](docs/getting-started.md) goes through this step by step, and
[Connecting a client](docs/clients.md) covers other clients and approval rules.

## Security

Estus is a policy and honesty layer between an agent and OpenSSH. It is **not a
sandbox**: `exec_command` runs arbitrary shell on the target when you enable it,
and anything that runs as the same OS user as Estus can bypass it. The
[security model](docs/security.md) says what is and isn't enforced, and
[deployment](docs/deployment.md) shows how to run it with separated accounts.
To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Documentation

- [Getting started](docs/getting-started.md): zero to a working read-only setup
- [Concepts](docs/concepts.md): tools, tiers, targets, policy, previews, quarantine
- [Connecting a client](docs/clients.md): Claude Code and other MCP clients
- [Configuration](docs/configuration.md) and [policy](docs/policy.md): every key, with recipes
- [Catalog](docs/catalog.md) and the [per-tool reference](docs/tools/catalog-reference.md)
- [Troubleshooting](docs/troubleshooting.md)
- [All documentation](docs/README.md), [examples](examples/README.md) and [contributing](CONTRIBUTING.md)

## License

[AGPL-3.0-or-later](LICENSE).

### Third-party code

The ethtool netlink support shipped to targets includes files vendored from the
Linux kernel (`tools/net/ynl` and the ethtool netlink spec, tag v6.18), used
under BSD-3-Clause. See
[src/native_payload/libraries/README.md](src/native_payload/libraries/README.md)
and the licence texts in `src/native_payload/libraries/LICENSES/`.
