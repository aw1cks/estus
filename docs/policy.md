# Access policy

Use this page to decide what your agent may run on each host and to check the
result without logging in. Start with a [configuration recipe](configuration.md)
if you don't have an `estus.toml` yet.

## Check policy with `auth`

Save the [production and development example](configuration.md#production-and-development-hosts)
as `estus.toml`. Ask Estus which profile applies to `web-1`:

```sh
estus --config estus.toml auth explain web-1
```

Output, omitting the final tool-count line:

```text
Target:          web-1 (configured mode)
Matched groups:
  - group "prod" -> profile "prod" (labels {env="prod"})
Effective policy (strictest-wins across 1 match):
  allowed:         yes
  max_tier:        inspect    (group "prod" -> profile "prod")
  require_preview: true       (group "prod" -> profile "prod")
  capabilities:    named, file_read
  sudo:            disabled
```

`allowed: yes` means the target is allowed, not that every tool is. To check
one exact tool name, run:

```sh
estus --config estus.toml auth can-i exec_command web-1
```

```text
no   (capability "exec" disabled by matched profile(s) (group "prod" -> profile "prod"))
```

```sh
estus --config estus.toml auth can-i exec_command dev-1
```

```text
yes
```

Both commands accept `--json`. For a valid invocation, exit `0` means allowed
and `1` means denied; CLI or configuration errors use exit `2`. `auth` checks
startup policy, not call arguments, live quarantine state, preview receipts or
runtime readiness. It opens no SSH session. In open mode (including
`open_destinations`), host matching can
run local `ssh -G`, which can evaluate `Match exec` in your SSH config.

## How a call is authorized

These are the policy layers, not a guarantee of the order in which individual
errors are reported. See [concepts](concepts.md#how-a-call-is-authorized) for an
overview.

1. **Capabilities** set the server-wide ceiling.
2. **Selection** determines which tools to offer within that ceiling.
3. **Target policy** restricts the destination, tool names, tier and sudo route.
4. **Profiles and groups** add limits for this host; the strictest matching
   profile rules win.
5. **Call checks** validate the actual arguments and limits before dispatch.
   Quarantine and any required matching preview can still stop a mutation.

A tool listed by the server is not necessarily allowed on every target. Local
control tools such as `observe_targets` do not use the remote call path.

## Capabilities

| Key in `[capabilities]` | What it controls |
| --- | --- |
| `named` | Configured catalog and custom tools |
| `file_read` | `inspect_file`, `inspect_directory`, `observe_stat` |
| `file_write` | Builtin file and directory changes |
| `exec` | `exec_command` and `exec_argv` |
| `sudo` | `exec_sudo` and calls using a named automation authority |

In headless mode, if you omit `[capabilities]`, only `named` defaults to `true`.
If you supply the table, each omitted key defaults to `false`. In workstation
mode omitted keys default to `true`. Turning on `named` alone does not select
any tools in headless mode. Turning on `sudo` does not set up a sudo route.

### Shorthands

Instead of a table, `capabilities` can be one of four names. A shorthand sets all
five switches at once, so it doesn't depend on the defaults above.

| Value | `named` | `file_read` | `file_write` | `exec` | `sudo` |
| --- | --- | --- | --- | --- | --- |
| `"catalog_only"` | on | off | off | off | off |
| `"catalog_and_file_read"` | on | on | off | off | off |
| `"all"` | on | on | on | on | on |
| `"none"` | off | off | off | off | off |

```toml
capabilities = "catalog_and_file_read"
```

> **Note:** Capabilities switch groups of tools on; they don't limit what the
> catalog tools can do. With `named` on, every catalog tool your `[selection]`
> enables is published, `change_*` tools included. To keep a host to reads, cap
> its tier with `max_tier = "inspect"` on the target or in a profile.

`"catalog_only"` is the same as omitting `capabilities` in headless mode.
Profiles accept the same shorthands. An unknown name fails to load.

`observe_targets` and `inspect_output` need no capability. Publishing
`change_target_quarantine_clear` requires at least one of `named`, `file_write`,
`exec` or `sudo`. You can remove these local control tools with global
`selection.deny`. See the [builtin tool reference](tools/builtin.md).

## Targets

The agent passes the logical name in `host`, not the SSH alias. Headless mode
accepts only configured names. Workstation mode can accept raw SSH destinations
if neither `[targets]` nor `targets_dir` is present, or if you set the
top-level `open_destinations = true`.

With `open_destinations = true` (workstation mode only; a headless file with it
fails to load, and no flag or environment variable sets it) the configured
`[targets]` keep their own rules exactly as before. Any other safe SSH
destination is accepted as in open mode and is governed by groups and profiles
alone, including `ssh -G` canonical-hostname matching. Every such destination is
resolved with `ssh -G` before a call and denied if that fails. Such a host never
gets a target `sudo` route; it can elevate only through a profile's
same-account `sudo` grant. This applies to builtin tools, catalog tools and
custom `native_argv` tools without `targets`. A destination that is, or
resolves to, a configured target's `ssh_host` or elevated `sudo` host is
denied: use the target's name, so its own rules apply. Estus emits the
`open_destinations_enabled` `config_warning` at startup, `auth explain` prints
`open_destinations` and whether the host is a configured target, and
`observe_targets` carries a `hint` that other destinations are accepted.

| Key in `[targets.<name>]` | Default | What it controls |
| --- | --- | --- |
| `ssh_host` | Required | Ordinary OpenSSH destination. Must be nonempty, with no whitespace, NUL or leading `-`. |
| `description` | Unset | Advisory text in discovery, up to 1024 UTF-8 bytes |
| `labels` | Empty | Up to 16 labels for discovery and group matching. Keys are 1–64 bytes and values up to 256 bytes. Descriptions and label keys and values share a 65536-byte budget across all targets. |
| `max_tier` | No extra ceiling | Highest [tier](concepts.md#tiers) this target permits for remote tools |
| `selection` | Inherit | Target-specific tool filter, intersected with the global set |
| `require_preview` | Inherit | Override the effective preview rule; see [preview gating](#preview-gating) |
| `profile` | Unset | Built-in or custom profile to combine with any matching groups |
| `sudo` | No explicit route | Policy for `exec_sudo`; separate from catalog automation authorities |

### Sudo routes

| Key in `[targets.<name>.sudo]` | Default | What it controls |
| --- | --- | --- |
| `mode` | `disabled` if the table is absent; otherwise required | `disabled`, `same-account` (ordinary SSH login), or `separate-identity` (different SSH destination) |
| `ssh_host` | Required in `separate-identity` mode only | Elevated destination. It cannot equal any configured ordinary SSH destination string. |
| `users` | `["root"]` | Nonempty list of distinct POSIX account names |
| `programs` | Unrestricted by Estus if omitted | Exact permitted `argv[0]` paths. Use distinct absolute paths without a trailing slash or NUL. `[]` denies all programs. |

`programs` does not filter the remaining arguments. OpenSSH and the host's
sudo policy still decide whether the login and command succeed. See the
[separate-identity recipe](configuration.md#a-separate-ssh-identity-for-sudo)
and [deployment](deployment.md).

Top-level `disclose_sudo_policy` defaults to `false`. Set it to `true` to show
the sudo users and programs a call to the host would use in the
`estus://targets/{host}/policy` resource: the target's explicit route, or else
the grant of the profiles that match it. It doesn't change what the agent may
run.

## Selection

In headless mode, the global selection starts with the builtins permitted by
`[capabilities]`. Each list defaults to empty:

| Key in `[selection]` | Effect |
| --- | --- |
| `presets` | Adds the members of each named [catalog preset](catalog.md). |
| `allow` | Adds tools by exact name. It cannot turn on a capability. |
| `deny` | Removes names, including builtins. It wins over `allow` and `presets`. |

Global lists require known names with no duplicates within a list. The loader
accepts up to 32 preset entries and 256 entries per global `allow` or `deny`
list, and up to 256 tool definitions. Use headless mode for site-controlled
catalog selection. Workstation mode has its own automatically loaded catalog
and does not use global `[selection]` as an allowlist for that catalog.

For `[targets.<name>.selection]`, `allow` or `presets` starts a narrower list;
`deny` alone subtracts from the global set. An empty table denies all remote
tools on that target. Omitting the table inherits the global selection.

A profile's `selection` uses the same keys. With `allow` or `presets`, it
keeps capability-permitted builtins as well as the named additions; use
`deny` to remove a builtin. A `deny`-only table subtracts from the global
selection, and an empty table denies all remote tools. Omitting a profile's
selection inherits its parent profile's selection, if any.

## Catalog overlays and custom definitions

A `[tools.<name>]` table without `execution` sets site policy
for a selected catalog tool. For example, this allows the NIC stats collector
for one interface and shortens its timeout:

```toml
capabilities = { named = true }

[selection]
allow = ["observe_nic_stats"]

[targets.web-1]
ssh_host = "web-1"

[automation.targets.web-1]
destination = "web-1"

[tools.observe_nic_stats]
targets = ["web-1"]
constraints = { allowed_interfaces = ["eth0"] }
limits = { timeout_secs = 20 }
```

| Overlay keys | How Estus applies them |
| --- | --- |
| `targets`, `authority`, `input_schema`, `input_map` | Replace the corresponding value as a whole. If you omit `targets`, the tool starts with all configured targets, subject to the per-tool target limit and other policy. |
| `fixed_args`, `limits`, `constraints` | Merge tables by key. New values replace the entire value at that key, including lists. Estus discards any template `constraints` first: allowlists come from your site. |

The catalog supplies all other fields, including the description, revision,
effects and result contract. The `limits` keys are `timeout_secs` and
`max_output_bytes`. `constraints` supports `allowed_units`, `allowed_keys`,
`allowed_interfaces` and `allowed_packages`; see the
[tool reference](tools/catalog-reference.md) for the policy each tool accepts.
If a template requires site policy, supply it in `fixed_args`, `constraints`
or `input_schema` before you enable it. Every target on a tool must have a
mapping for the tool's [automation authority](configuration.md#automation-routes-automation).
A remote definition accepts up to 32 distinct configured targets.

### Overlays in workstation mode

Workstation mode loads the catalog's reviewed workstation tools on its own.
These include the read-only `observe_systemd_unit`, `observe_network`,
`observe_network_routes`, `observe_network_route_lookup`, `observe_network_rules`,
`observe_network_namespaces` and `inspect_sockets`, which use wildcard allowlists
(all units, interfaces, destinations, namespaces and ports). List any other catalog tool in
`selection.allow` to add it, with a `[tools.<name>]` overlay when the catalog
marks it `policy_required`. Without
`targets`, the tool takes any destination the destination policy allows,
with no 32-target limit: any safe SSH destination when there is no `[targets]`
table, or any configured target otherwise. Profiles decide which hosts may
call it, so use a profile `selection` or `max_tier` to keep it on the groups
you mean:

```toml
mode = "workstation"
default_profile = "prod"

[selection]
allow = ["observe_systemd_unit", "observe_network", "change_systemd_unit"]

[tools.observe_systemd_unit]
fixed_args = { allowed_units = ["*"] }

[tools.observe_network]
fixed_args = { operator_policy = { interfaces = ["*"] } }

[tools.change_systemd_unit]
constraints = { allowed_units = ["containerd.service", "kubelet.service"] }

[profiles.dev-k8s]
extends = "dev"
capabilities = { sudo = true }
sudo = { mode = "same-account", users = ["root"] }

[[groups]]
name = "dev-k8s"
match_hosts = ["dev-k8s[mw][0-9]*"]
```

Here every host can read unit and interface state, and `prod` (the default)
stops below `change`. `constraints` lists exact names and also limits what the
caller may pass, so a list of up to 32 names fits there. To allow any name, set
the collector's own list to `["*"]` in `fixed_args`, as above. Workstation mode
already publishes `observe_systemd_unit`, `observe_network`,
`observe_network_routes`, `observe_network_route_lookup`, `observe_network_rules`,
`observe_network_namespaces` and `inspect_sockets` this way, with all units,
interfaces, destinations, namespaces and ports allowed, so you need an overlay for them only to narrow
the list. It also publishes `observe_filesystem_usage` for the paths `root`
(`/`), `var`, `tmp`, `home` and `run`; overlay it to name your own paths.
`observe_sysctl` is not published by default: its key enum is the policy, so it
needs an overlay.

`change_systemd_unit` runs only on `dev-k8s` hosts:
catalog tools whose authority is `automation:catalog` elevate with
same-account `sudo` to root, which a profile grants with the `sudo` table above,
or a target's `sudo` route grants for that target. Overlaying a reviewed
workstation tool replaces its workstation entry with the catalog definition
plus your policy.

A table **with** `execution` is a complete custom definition, not an overlay.
It sets `description`, `revision`, `authority`, `effects`, `execution` and
`result`, plus `targets` for a configured remote tool. It can also set
`input_schema`, `fixed_args`, `input_map`, `argument_types`, `constraints`,
`preview` and `limits` where the executor supports them. Supported execution kinds are
`native_argv`, `native_payload`, `ansible_module` and `controller_script`.
In workstation mode a `native_argv` definition may omit `targets`: its `host`
then accepts any safe SSH destination the destination policy allows, subject to
profiles, `max_tier` and `require_preview`. With `authority = { sudo = "<user>" }`
and no `targets`, the tool is published only when `capabilities.sudo` is on and a
profile grants same-account `sudo` for that user and the tool's fixed program
(or a configured target's `sudo` route covers it); an unlisted host elevates only
through that profile grant. Headless mode still requires `targets`.

Instead of `targets`, a workstation tool without `targets` (overlay or custom
definition, any execution kind except `controller_script`) may set
`groups = ["web", …]`: one to 32 names of declared `[[groups]]`. The tool then
runs only on a host whose policy one of those groups matched, as `auth explain`
lists under `matched`; a host that only `default_profile`, `ip_literal_profile`
or `--yolo` covers is denied. `groups` narrows, it grants nothing: the host's
profiles still decide tier, preview and `sudo`. Setting both `targets` and
`groups`, or `groups` in headless mode, fails to load, and so does a name with
no `[[groups]]` entry.

For an Ansible module, see [Define your own Ansible tool](ansible-tools.md).

#### `native_argv` arguments

`argv` is a list of slots, rendered in order. A slot is one of:

| Slot | Renders |
| --- | --- |
| `"-l"` | That literal. |
| `{ input = "name" }` | The input's value as one element. The input must be required. If it can start with `-`, a fixed `"--"` must come before the slot. |
| `{ flag = "-r", input = "tier" }` | `-r`, then the value, when the input is present; nothing when absent. With `join = true`, one element `--flag=value` (the flag must start with `--` and contain no `=`). |
| `{ flag = "--force", when = "force" }` | The flag when the boolean input is `true`; nothing when `false` or absent. |
| `{ input = "mode", map = { delete = "-i", decommission = "--decommission" } }` | The literal mapped from the input's value when present. The input's `enum` must list exactly the map's keys. |

Rules, all checked when the config loads:

- `input_schema` may leave an input out of `required` only if every slot that
  uses it is a `flag`, `when` or `map` slot. Every input needs at least one slot.
- A value is never re-parsed as an option. A `flag` slot whose input could start
  with `-` (a string without `enum`, or an integer that can be negative) must set
  `join = true`. Plain `{ input }` slots keep the separator rule above.
- `flag`, `when` and `map` slots must come before a fixed `"--"`.
- Flags and mapped literals are 2 to 4096 bytes, start with `-`, contain no NUL,
  and are not `--`.
- `flag` takes a string or integer input, `when` a boolean, `map` a string with
  an `enum`. `oneOf` and other alternatives are not supported.
- Controller scripts receive every input, so their inputs stay required.

A change or exec `native_argv` tool may declare its dry run with
`preview = { tool = "preview_<x>" }`. That tool must be another `native_argv`
tool in the same config whose name starts with `preview_`, which declares no
`preview` itself, with the same authority, the same `targets` (or the same
`groups` when both omit `targets`) and the same inputs with the same domains.
Estus checks all of this when the config loads. The key is not accepted on
controller scripts, and `lowering` and `tool` cannot be combined.

The published schema lists optional inputs in `properties` only, and still sets
`additionalProperties = false`. For a CLI such as
`account-tool [-r TIER] [--reason=TEXT] [--force] [-i | --decommission] -- ACCOUNT`:

```toml
[tools.account_change]
description = "Change an account with the reviewed account-tool"
revision = "1"
targets = ["prod"]
authority = { sudo = "root" }
effects = ["persistent_write"]
execution = { kind = "native_argv", program = "/usr/local/bin/account-tool", argv = [
  { flag = "-r", input = "tier" },
  { flag = "--reason", input = "reason", join = true },
  { flag = "--force", when = "force" },
  { input = "mode", map = { delete = "-i", decommission = "--decommission" } },
  "--",
  { input = "account" },
] }
input_schema = { type = "object", additionalProperties = false, required = ["account"], properties = { tier = { type = "string", maxLength = 16, enum = ["admin", "ops"] }, reason = { type = "string", maxLength = 128 }, force = { type = "boolean" }, mode = { type = "string", maxLength = 16, enum = ["delete", "decommission"] }, account = { type = "string", maxLength = 32 } } }
result = { kind = "command" }
```

### Use different allowlists on two hosts

An overlay is shared across its targets. To let `web-1` inspect only `eth0` and
`db-1` inspect only `bond0`, [export](catalog.md) `observe_nic_stats` and copy
its full definition twice into your main config. Use an absolute export path
so each copy can refer to the exported collector. Rename each tool table and
its nested tables:

| Definition name | `targets` | `constraints.allowed_interfaces` |
| --- | --- | --- |
| `observe_nic_stats_web` | `["web-1"]` | `["eth0"]` |
| `observe_nic_stats_db` | `["db-1"]` | `["bond0"]` |

Keep an `[automation.targets]` mapping for each host. Select both new names
in `selection.allow` instead of the original. Check each name against both
hosts with `auth can-i`. When copying a mutation, check preview support too:
renaming a native tool can break its built-in pairing.

## Profiles and groups

Profiles are reusable limits, not a way to turn on a disabled global
capability. The built-in profiles have no additional selection filter.

| Profile | `max_tier` | `require_preview` | Capabilities allowed | Sudo policy | `allow_ip_literals` |
| --- | --- | --- | --- | --- | --- |
| `deny` | No calls | `true` | None | Disabled | `false` |
| `prod` | `inspect` | `true` | `named`, `file_read` | Disabled | `false` |
| `prod-change` | `change` | `true` | `named`, `file_read` | Disabled | `false` |
| `dev` | `exec` | `false` | `named`, `file_read`, `file_write`, `exec` | Disabled | `false` |
| `lab` | `exec` | `false` | All | Same-account root | `true` |

In `[profiles.<name>]`, `extends` names a parent profile. Without it, a custom
profile starts from `prod`. Set `max_tier`, `require_preview`, `capabilities`,
`sudo`, `selection`, `allow_ip_literals` or `require_confirmation_above` to
override inherited settings.
Capability keys override individually; `sudo` and `selection` replace their
inherited settings. Estus rejects inheritance cycles and bounds recursive
inheritance resolution to eight levels. You cannot redefine built-in profiles.

| Key in each `[[groups]]` entry | Effect |
| --- | --- |
| `name` | Required, unique group identifier |
| `profile` | Built-in or custom profile to apply; defaults to `name` |
| `match_hosts` | Up to 64 nonempty patterns of up to 256 bytes each, without ASCII whitespace or control characters. Any pattern may match; glob matching is ASCII case-insensitive, with `*`, `?` and character classes such as `[0-9]`, `[a-c]` or `[!0-9]`. A `[` must open a closed, nonempty class. |
| `exclude_hosts` | Up to 64 patterns in the same syntax that remove hosts from `match_hosts`. Requires `match_hosts`. A leading `!` in `match_hosts` is rejected; list the pattern here instead. |
| `match_labels` | Up to 16 exact key/value matches on a configured target. All pairs must match. Keys and values are nonempty and at most 64 and 256 bytes, respectively. |

Set at least one matcher. If you set both, both must match. Estus accepts up to
64 custom profiles and 64 groups, including drop-ins. Their names are 1–64
bytes: ASCII letters, digits, `-`, `_` or `.`.

**Strictest wins.** Estus combines all matching group profiles plus any
explicit target `profile`. A denial wins, the lowest `max_tier` applies,
capabilities and selections intersect, and any matching `require_preview = true`
sets the profile's preview requirement. Profile sudo grants intersect: modes
must agree, separate-identity destinations must agree, and only common users
and programs remain. File order has no effect.

For `exec_sudo`, an explicit enabled target sudo route supplies the users and
programs; profile capability, tier and selection limits still apply. Without
such a route, an effective same-account profile grant can supply it. A profile
does not by itself supply a separate-identity route for `exec_sudo`.

If no group or explicit target profile applies, Estus uses `default_profile`
if set. If profile policy is active but no profile applies and there's no
fallback, Estus denies access. Use `default_profile = "deny"` to make the
fallback explicit.

For example, to give every `k8sm`/`k8sw` node full dev access except its
`-ilo` management controller:

```toml
default_profile = "prod"

[[groups]]
name = "dev"
match_hosts = ["dev-k8s[mw][0-9]*"]
exclude_hosts = ["*-ilo"]
```

`exclude_hosts` is checked per name. A group applies when one of the host's
names (the name you pass, a configured `ssh_host`, or the `ssh -G` hostname)
matches `match_hosts` and that same name matches no `exclude_hosts` pattern.
An alias therefore can't leave a stricter group by having an excluded name of
its own. `auth explain` lists groups that matched only excluded names under
`excluded_groups`.

### User confirmation

Two profile keys make Estus ask the user before a call runs on a host the
profile applies to:

| Key | Effect |
| --- | --- |
| `require_confirmation_above` | A tier. Calls above it need confirmation. `"exec"` turns it off, since no tier is above `exec`. |
| `require_confirmation_for_probes` | `true` also confirms active probes (`inspect_icmp_probe`, `inspect_tcp_connect_probe`, `inspect_network_path_probe`, `inspect_dns_lookup`: catalog tools with the `probe` effect), which are `inspect` tier. |

With `require_confirmation_above = "inspect"`, `observe_*` and the passive
`inspect_*` reads (files, directories, processes, sockets, logs) run without a
prompt; `preview_*`, `change_*` and `exec_*` (including `exec_sudo`) ask. Add
`require_confirmation_for_probes = true` to ask for the probes as well. When
several profiles match a host, the lowest threshold wins and any of them can
turn on probe confirmation. Built-in profiles set neither; a child profile
inherits both from its parent.

```toml
default_profile = "prod"            # unmatched hosts: read-only

[profiles.prod-confirm]             # dev's access, but every write or exec asks
extends = "dev"
require_confirmation_above = "inspect"
require_confirmation_for_probes = true

[[groups]]
name = "dev"                        # no prompts
match_hosts = ["dev-k8s[mw][0-9]*"]

[[groups]]
name = "prod"
profile = "prod-confirm"
match_hosts = ["prod-*", "*-ilo"]
```

`estus auth explain` shows the threshold and lists the permitted tools that
would ask under `tools.requires_confirmation`. `estus auth can-i --json` reports
`requires_confirmation` and `confirmation_source`, the matched profile that
asks, alongside `allowed`, `tier`, `matched` and `resolved_ssh_hostname`. The
`estus://targets/{host}/policy` resource has the same answer under
`confirmation` (`above`, `probes`, their sources and the server's `mode`), with
`capabilities`, `max_tier`, `sudo_mode` and `sudo_policy` resolved from the
matched profiles. A call that policy denies anyway, such as one above the
host's `max_tier`, is refused without a prompt.

#### How Estus asks

By default (`--confirm-mode=elicit`) Estus asks through the MCP client:

- with an `elicitation/create` request, to a client that declared the
  `elicitation` capability (`{}` or `{ "form": {} }`);
- on protocol `2026-07-28` and later, with an `input_required` result the
  client answers by retrying the call. That answer is valid once, for the
  same tool, host and arguments.

The prompt is Markdown: the tool, tier and host, the `ssh -G` hostname when
there is one, the matched groups and profiles, the profile that asks, the
account for `exec_sudo`, and the command, argv or file content in a fenced
block. Content beyond 30 lines or 2 KiB is cut, with its total size shown;
`stdin` shows only its size. The form has one `confirm` field, set to no by
default, so submitting it untouched does not run the call.

The call runs only if the user accepts with `confirm` set to yes. If the client
does not support form elicitation (a headless subagent, for example), or the
user declines, cancels or doesn't answer within `limits.max_timeout_secs`, the
call fails with `policy_denied` and nothing runs. The operation's own deadline
starts after the user confirms, so time spent reading the prompt doesn't
shorten it. Each prompt's outcome is written to the audit log as a
`confirmation` event.

#### Client plugins: `--confirm-mode=external`

`estus --confirm-mode=external` tells Estus that a client plugin has already
asked, so it doesn't send `elicitation/create`; it records each such call as a
`confirmation` event with outcome `external`. `auth can-i` and `auth explain`
answer the same in either mode, which is how the plugin finds out what to ask
about. [OMP's extension](clients.md#confirming-calls-in-omp) works this way.

The mode is a command-line flag of the MCP server entry, not an `estus.toml`
key or an environment variable, because one config file usually serves several
clients: a key would stop the prompts in all of them. Use it only in the entry
of a client that loads the plugin in every session, subagents included. Estus
cannot tell whether the plugin ran: with the flag and without the plugin,
calls that need confirmation run unconfirmed. On a workstation, where the
client, its plugins and Estus run as your user, that is the same trust you
already give the client.

If one server entry is shared by several clients, use
`--confirm-mode=external:<client name>` instead. Estus then skips the prompt
only for calls from the client whose MCP `clientInfo.name` is exactly that
name, and asks every other client through elicitation. Each `confirmation`
audit record carries the calling client's name in `client`, which is how to
find the name to use. The name is reported by the client itself, so this
separates clients you run; it is not authentication.

Confirmation is answered by the client, which may be set to accept on its
own. It is not a substitute for `max_tier`, capabilities or selection.

### SSH aliases and IP literals

For configured targets, `match_hosts` tests the logical name and `ssh_host`.
For open destinations, Estus also runs `ssh -G` before each call and tests the
returned `hostname` when available. An alias pointing at a hostname matched by
a stricter group can therefore match that group too. If `ssh -G` fails, times
out, or its result is not available when the call is evaluated, the host is
denied for that call rather than matched by its alias alone. This is SSH config
resolution, not an address lookup or verification of the remote host. Use
configured targets if you need a closed inventory.

Estus skips an otherwise matching group with `allow_ip_literals = false` when
the destination is an IPv4 or IPv6 literal. This also covers a configured
`ssh_host` literal or one found via `ssh -G`. The guard skips groups; it does
not override an explicit target profile or `default_profile`. Use a restrictive
fallback so a skipped group cannot give a literal broader access.

When no group or target profile applies to an IP literal, Estus uses the
top-level `ip_literal_profile` if set, and `default_profile` otherwise. This
lets unmatched hostnames fall back to a read-only profile while raw addresses
are denied:

```toml
default_profile = "prod"
ip_literal_profile = "deny"
```

Like `default_profile`, setting `ip_literal_profile` turns on profile policy,
so set `default_profile` too if hostnames that no group matches should keep
access.

Because an alias whose `ssh -G` hostname is an IP literal counts as an IP
literal, such an alias also gets `ip_literal_profile` unless a group with
`allow_ip_literals = true` matches it. Check a host with `estus auth explain`:
`skipped_ip_groups` lists groups the guard skipped.

## Drop-in directories

See the [Nix or Home Manager recipe](configuration.md#nix-or-home-manager-drop-ins)
for complete files. Set the directory paths at the top level of the main file:

| Key | Single-entry file | Multi-entry file |
| --- | --- | --- |
| `profiles_dir` | Profile fields; filename stem is its name | `[profiles.<name>]` tables |
| `groups_dir` | Group fields; `name` defaults to the filename stem | `[[groups]]` entries |
| `targets_dir` | Target fields; filename stem is its name | `[targets.<name>]` tables |

All three paths default to unset. Relative paths resolve against the main
TOML file's directory. An explicit directory must exist and be readable. Estus
scans only the immediate directory for `.toml` entries, up to 64 files per
directory and 1 MiB per file. Symlinks to readable regular files are allowed.
A drop-in can define only entries for its directory's section. Duplicate
names, including names already in the main file, fail startup rather than
replacing a definition. An empty `targets_dir` still closes destinations to
configured targets. Check drop-in sources with `auth explain`.

## Preview gating

Set top-level `require_preview = true` to allow only
[previewable remote changes](concepts.md#preview-before-change); it defaults to
`false`. A matching profile can also require a preview. A target's explicit
`require_preview` is the final value: `false` turns the requirement off even if
the global setting or a matching profile says `true`.

**Builtin remote `change_*` and `exec_*` tools have no preview pairing.**
Estus refuses them with `preview_required` when the gate is on, including
`exec_sudo`. This does not block reads, previews or the local
`change_target_quarantine_clear` control tool. Catalog changes without a
qualified pairing for the requested operation are also refused.

A `native_payload` tool declares its pairing in its definition with
`preview = { lowering = "<name>" }`. The lowering turns the tool's arguments
into the change intent that a preview and the change it authorizes both digest.
Built-in lowerings are `kernel_module`, `sysctl` (a preview tool with a `mode`
input of `config` or `runtime`), `sysctl_config`, `sysctl_runtime` and
`systemd`. Estus rejects `preview` on other execution kinds, an unknown
lowering, a tool whose tier is observe or inspect, and `sysctl` on a tool that
is not a `preview_*` tool. An `ansible_module` tool on `ansible.builtin.apt`,
`dnf`, `dnf5` or `package` is paired by its module and needs no declaration.
A config copied from an older catalog release lacks the key on its payload
tools, so those changes are refused under `require_preview` until you re-copy
the definition or add it.

For a paired change, run the corresponding preview on the same target with
the same change intent under the same authority role. The change rechecks
remote pre-state before dispatch and consumes the matching preview if it is
still valid. If the arguments or pre-state differ, the preview expired, or
it was already used, run it again. `auth can-i` can report that a route
requires a preview; it does not prove a specific invocation can be paired or
that a matching preview exists.

### Declared previews

A `native_argv` change tool with `preview = { tool = ... }` is allowed under
`require_preview` only after the named tool ran on the same target, under the
same authority role, with the same inputs, and exited `0`. The change consumes
that run once, within five minutes, just before it dispatches. The match covers
the change tool's name and its input values; `host`, `timeout_secs` and
`retain_output` are not part of it. Without `require_preview`, nothing is
consumed and the change runs as usual.

Estus does not observe the target for a declared preview. It cannot tell
whether the target changed between the dry run and the change, or whether the
tool you named really is a dry run. It only proves that the named tool
succeeded for these inputs. Estus therefore marks such a call `declared` in
the audit log, against `qualified` for catalog pairings that compare remote
pre-state.
