# Connecting a client

How to launch Estus from an MCP client and set approval prompts that match each
tool's [tier](concepts.md#tiers).

Estus is a stdio MCP server. Every client does the same thing: run `estus` as a
child process and talk to it over stdin/stdout. Estus writes only MCP messages to
stdout; diagnostics go to stderr.

Always pass an **absolute path** to the config file. The client's working
directory is not yours.

If your client has a request timeout, set it to at least `max_timeout_secs + 30`
seconds (630 seconds, or 630000 ms, with the default limits). Estus ends every
call by its deadline: at most `[limits].max_timeout_secs` after the request
arrives, connection setup included, plus a few seconds of cleanup. A client that
gives up sooner reports a timeout while the operation may still be running.
Under `--confirm-mode=elicit`, a call that waits for
[user confirmation](policy.md#user-confirmation) can take up to
`max_timeout_secs` longer (`2 * max_timeout_secs + 30` seconds, or 1230000 ms
with default limits; `programs.estus.mcp.recommendedElicitTimeoutMs` in Home
Manager) because the operation's deadline starts after the user confirms; under
`--confirm-mode=external`, confirmation finishes before the MCP call starts, so
`max_timeout_secs + 30` seconds (`recommendedTimeoutMs`) suffices.

## Claude Code

```sh
claude mcp add estus -- estus --config /absolute/path/to/estus.toml
```

Everything after `--` is the command Claude Code runs. Add `--scope user` to make
it available in every project, or `--scope project` to share it through
`.mcp.json`. Check the connection with `claude mcp list`, or `/mcp` inside a
session.

### Approvals

Claude Code names MCP tools `mcp__<server>__<tool>`. With the server named
`estus`, set approvals by tier in `.claude/settings.json` (or your user settings):

```json
{
  "permissions": {
    "allow": ["mcp__estus__observe_*"],
    "ask": [
      "mcp__estus__inspect_*",
      "mcp__estus__preview_*",
      "mcp__estus__change_*",
      "mcp__estus__exec_*"
    ]
  }
}
```

Allow rules accept a glob only after the literal `mcp__<server>__` prefix, which
is what the `observe_*` rule above does. If you named the server something other
than `estus`, change the prefix to match.

### Prompts and the skill

Estus publishes four MCP prompts: `triage_host`, `diagnose_service`,
`safe_change` and `network_triage`. In Claude Code they run as
`/mcp__estus__triage_host` and so on.

[`skills/estus-sre/SKILL.md`](../skills/estus-sre/SKILL.md) is an agent skill that
teaches a model the Estus workflow: observe first, preview before change, and how
to handle uncertainty. To use it, copy the `estus-sre` directory into
`~/.claude/skills/` (all projects) or `.claude/skills/` (one project). The same
file also lists every tool name by tier, and is a convenient source for approval
rules.

## Claude Desktop, Cursor and other JSON-configured clients

Most clients read a JSON file with an `mcpServers` object. Find where your client
keeps it, and add:

```json
{
  "mcpServers": {
    "estus": {
      "command": "estus",
      "args": ["--config", "/absolute/path/to/estus.toml"]
    }
  }
}
```

If `estus` isn't on the client's `PATH` (GUI apps often have a short one), use
the full path to the binary as `command`.

## Home Manager

The Nix flake exports `homeModules.default`. It needs a Home Manager release
that has [`programs.mcp`](https://github.com/nix-community/home-manager/blob/release-26.05/modules/programs/mcp.nix),
26.05 or later.

```nix
{
  imports = [ inputs.estus.homeModules.default ];
  programs.estus = {
    enable = true;
    settings = {
      capabilities = { named = true; };
      selection.allow = [ "observe_cpu" "observe_memory" ];
      targets.web-1.ssh_host = "web-1";
      automation.targets.web-1.destination = "web-1";
    };
  };
}
```

`settings` is the [configuration](configuration.md) as Nix, written to
`$XDG_CONFIG_HOME/estus/estus.toml`. Home Manager checks it with
`estus config check --no-path-checks` at build time, so a rejected config
fails `home-manager switch` rather than the client's startup. The build can't
see files outside the Nix store, so it doesn't check that `ssh.config_file`
and `ssh.executable` exist. Set `programs.estus.validate = false` to skip the
check.

The module adds an `estus` entry to `programs.mcp.servers` with the absolute
config path and enables `programs.mcp`. Clients that support it pick the entry
up through their own switch, for example
`programs.claude-code.enableMcpIntegration = true`. Set
`programs.estus.mcp.enable = false` to skip this and wire the client yourself.
Approval rules and the skill are not part of `programs.mcp`; set them on the
client, as in the sections above. The module doesn't set a client timeout,
because clients read that field differently;
`programs.estus.mcp.recommendedTimeoutMs` holds the value from
[above](#connecting-a-client), computed from `settings.limits`, for your
client's own setting.

`programs.estus.omp` sets up [the OMP extension](#confirming-calls-in-omp):
`omp.enable = true` links it into `omp.extensionsDir` (default
`.omp/agent/extensions`; use `.config/omp/agent/extensions` if your OMP runs
with `PI_CONFIG_DIR=.config/omp`), built with this module's `estus` and config
path baked in. The read-only `omp.mcpServer` holds the `command` and `args`
for OMP's MCP entry, including `--confirm-mode=external`. The module doesn't
add that flag to `programs.mcp.servers.estus`, which other clients share, and
doesn't write OMP's MCP config; put the entry there yourself, under the name in
`omp.serverName` (default `estus`). The package itself is installed in
`home.packages`, so `estus auth explain`, `auth can-i` and `doctor` are on
`PATH`.

Use `programs.estus.package = inputs.estus.packages.${pkgs.stdenv.hostPlatform.system}.automation`
for the build that ships an Ansible bundle. The package puts its own OpenSSH
first on `PATH`, but on macOS the module sets `settings.ssh.executable` to
Apple's `/usr/bin/ssh` by default, which reads Keychain-backed keys and
`UseKeychain` lines in `~/.ssh/config`. To use OpenSSH from nixpkgs instead, set
`settings.ssh.executable = "${pkgs.openssh}/bin/ssh"`.

### Overlay

`inputs.estus.overlays.default` adds `estus` and `estus-automation` to `pkgs`,
built with your nixpkgs instead of the one this flake pins. It needs a Rust
1.88 or later in that set, and the binary cache below won't have it. Use it with
`programs.estus.package = pkgs.estus;`.

### The skill

`programs.estus.skills` holds one directory per agent skill; the module doesn't
install them. For Claude Code:

```nix
programs.claude-code.skills.estus-sre = "${config.programs.estus.skills}/estus-sre";
```

Without the module, use `inputs.estus.packages.${system}.skills`.

### Binary cache

CI pushes `default`, `automation` and `skills` for every commit on `main` that
passes, on x86_64-linux, aarch64-linux and aarch64-darwin, to
`https://aw1cks-estus.cachix.org`. Without it, Nix builds Estus from source.
A flake's `nixConfig` doesn't apply to flakes you import, so add the cache to
your own Nix settings. On NixOS or nix-darwin:

```nix
nix.settings = {
  substituters = [ "https://aw1cks-estus.cachix.org" ];
  trusted-public-keys = [ "aw1cks-estus.cachix.org-1:J4jI1cSMiSkNNjHbyA1wyavdwMeqT2EHAwuboKZ/jNk=" ];
};
```

With standalone Home Manager, put the same in `nix.conf`
(`extra-substituters`, `extra-trusted-public-keys`). Only trusted users can
add substituters. `nix run github:aw1cks/estus` offers the cache through the
flake's `nixConfig`; answer yes to the prompt, or pass `--accept-flake-config`.
Don't set `inputs.nixpkgs.follows` on `inputs.estus`, or your build differs from
the cached one. A commit is cached once CI has passed on it, so a lock that
points at a commit on `main` or at a release tag normally hits the cache.

## OMP

OMP reads project MCP servers from `.omp/mcp.json`:

```json
{
  "mcpServers": {
    "estus": {
      "type": "stdio",
      "command": "estus",
      "args": ["--config", "/absolute/path/to/estus.toml"],
      "timeout": 630000
    }
  }
}
```

`timeout` is the client's own limit in milliseconds. Set it from your Estus
config's `max_timeout_secs`, as [above](#connecting-a-client); 630000 fits the
default limits. OMP hides the server's stderr and reports a failed start as a
generic EOF; see [troubleshooting](troubleshooting.md).

### Confirming calls in OMP

OMP shows MCP elicitation as a generic form. The bundled extension,
[`clients/omp/estus-approval-guard.ts`](../clients/omp/estus-approval-guard.ts),
uses OMP's own approval dialog instead: the half-second arming delay, `Ctrl+O`
to switch between the summary and the full call, and typing in the composer to
deny. It decides nothing itself. For each Estus call with a `host`, it runs
`estus --config <estus.toml> auth can-i --json` and asks only when Estus
reports the call as allowed and needing
[confirmation](policy.md#user-confirmation):

- Allowed and no confirmation needed: the call goes ahead.
- Not allowed: blocked by the guard with the policy denial reason (so a
  mid-session config tightening cannot pass unprompted to a running
  `--confirm-mode=external` server). If a sibling MCP server shares this
  server's prefix (for example `estus-dev` under `estus`), list it in
  `ESTUS_OMP_SIBLINGS` so its own guard handles it; otherwise unknown tool
  names fail closed with a mismatch warning.
- Needs confirmation: OMP's approval dialog. The title reads
  `Estus <tool> (<tier>) → <host> [<group>]`; the details show the policy that
  asks, the account for `exec_sudo`, shell, working directory, command or
  argv, path, rename, content (six lines in the summary, all of it with
  `Ctrl+O`), stdin size, timeout and the remaining arguments. There is no
  "approve for this session": each call asks again.
- No interactive UI (print mode, subagents): the call is blocked.
- `auth can-i` fails, times out or prints something unexpected: the dialog
  shows the failure and asks anyway; without a UI the call is blocked. It
  never lets such a call through unasked.

The extension handles `tool_call` before OMP's own approval rules, so it also
asks under `--yolo` and `--auto-approve`. It caches each `(host, tool)` answer
for the session and drops the cache when `estus.toml` changes.

To use it, launch Estus for OMP with `--confirm-mode=external`, so Estus
doesn't ask a second time:

```json
{
  "mcpServers": {
    "estus": {
      "type": "stdio",
      "command": "estus",
      "args": ["--config", "/absolute/path/to/estus.toml", "--confirm-mode=external"],
      "timeout": 630000
    }
  }
}
```

Then copy or link the extension into OMP's `extensions` directory
(`~/.omp/agent/extensions`, or `~/.config/omp/agent/extensions` with
`PI_CONFIG_DIR=.config/omp`), or list it under `extensions:` in OMP's
`config.yml`. With Home Manager, use [`programs.estus.omp`](#home-manager);
`nix build github:aw1cks/estus#omp-extension` builds it with the `estus` path
baked in. The extension reads three environment variables, which override any
value baked in at build time:

| Variable | Default |
| --- | --- |
| `ESTUS_OMP_BIN` | `estus` on `PATH` |
| `ESTUS_OMP_CONFIG` | `$XDG_CONFIG_HOME/estus/estus.toml`, else `~/.config/estus/estus.toml` |
| `ESTUS_OMP_SERVER` | `estus`, the server's name in OMP's MCP config |

Point `ESTUS_OMP_CONFIG` at the same file as the server's `--config`. One
extension guards one server entry, matched by OMP's tool prefix
`mcp__<server>_`. Keep `--confirm-mode=external` off any server entry the
extension doesn't guard, and off entries other clients use: Estus can't tell
whether the extension ran, so without it those calls would run unconfirmed.

The extension also prints the output of `exec_command`, `exec_argv` and
`exec_sudo` as plain text: a summary line, the other result fields on one line,
then `stdout:` and `stderr:` with the raw output. Without it, OMP shows the
reply as one JSON line with escaped output, which its bash tool cuts off. The
structured reply stays available to OMP.

When OMP runs MCP tools as bash commands, a call that waits more than 60
seconds on an Estus confirmation prompt moves to a background job and still
completes after you answer. With the extension and `--confirm-mode=external`,
the prompt is OMP's own dialog instead.

## Choosing approvals

Suggested defaults, matching the tiers:

| Tier | Prefix | Suggested |
| --- | --- | --- |
| observe | `observe_` | allow |
| inspect | `inspect_` | ask. These can read logs, files and process lists |
| preview | `preview_` | ask |
| change | `change_` | ask |
| exec | `exec_` | ask |

Client approvals are a convenience, not the control. A client prompt only helps
if you read it, and some clients can be told to skip prompts entirely. The
enforceable controls live in Estus: [capabilities, `max_tier`, selection and
`require_preview`](policy.md) decide what a host can do no matter what the client
is configured to allow. Set those to the most you would ever want an agent to do
on that host, then use client prompts for day-to-day friction.

If your client can't set approvals per tool or by prefix, lower `max_tier` for
the target instead (for example `max_tier = "inspect"` for a read-only host).

To prompt for the same calls in every client, set
[`require_confirmation_above`](policy.md#user-confirmation) in a profile.
Estus then asks through MCP elicitation, so the per-host rules live in one
place instead of in each client's settings. The client must support form
elicitation; a client that doesn't gets a denial for those calls. OMP users can
get OMP's own approval dialog with [the extension](#confirming-calls-in-omp).
