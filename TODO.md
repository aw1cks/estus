# TODO: Workstation Custom `native_argv` Tools & Control-Host Workflows

Follow-up improvements for using Estus in open workstation mode against automation control hosts (e.g. hosts running Ansible playbooks, Terraform plans, or containerised CLI workflows) without dropping confirmation on generic `exec_command` or closing open destinations with `[targets]`.

## 1. Support `dynamic_targets` on custom `native_argv` tools in workstation mode

**Problem**

- `native_payload` (`src/bindings/compiled/payload.rs:67`) and `ansible_module` (`src/bindings/compiled.rs:865`) already support `dynamic_targets = raw.targets.is_none() && workstation`, allowing them in open workstation mode without declaring `[targets]`.
- `RawExecution::NativeArgv` (`src/bindings/compiled.rs:1057-1065`) unconditionally rejects omitted `targets` and requires every entry to exist in `[targets]`.
- Declaring any `[targets]` table closes open destinations for the entire server (`docs/configuration.md`), so operators running open workstation mode cannot define typed, risk-tiered `native_argv` tools (such as `observe_*` dry-run/status wrappers that auto-approve alongside `change_*` apply wrappers that require confirmation).

**Implementation checklist**

- [ ] `src/bindings/compiled.rs` (`CompiledBinding::compile`): allow `dynamic_targets = raw.targets.is_none() && workstation` for `RawExecution::NativeArgv`; emit open `host` schema (`{"type": "string", "minLength": 1, "maxLength": 256}`) when `dynamic_targets` is true, and store `dynamic_targets` on `CompiledBinding`.
- [ ] `src/config/validation.rs` (`validate_bindings`): verify `native_argv` with `dynamic_targets` passes validation without requiring `[targets]` or `[automation.targets]`.
- [ ] `src/config/policy.rs` (`binding_enabled`, `dynamic_workstation_enabled`, `resolve_binding`):
  - Expose dynamic `native_argv` bindings in workstation mode (respecting `capabilities.sudo` and open sudo routes when `authority = { sudo = "..." }`).
  - In `resolve_binding`, handle `binding.has_dynamic_targets()` in `Mode::Workstation` when `self.targets` is `None`: validate `destination(host, "host")`, evaluate `self.evaluate_host_policy(host)`, check `effective.permits_binding_name(...)`, and resolve ordinary SSH or profile-granted same-account sudo.
  - Enforce `require_preview` gating consistently for `Change`/`Exec` tiers.
- [ ] `src/auth.rs`: ensure `auth can-i` and `auth explain` agree with `resolve_binding` for dynamic `native_argv` tools (including elevated `authority = { sudo = "..." }` and confirmation tier evaluation via `require_confirmation_above`).
- [ ] Tests: unit + `auth can-i` / `auth explain` coverage for dynamic `native_argv` tools in open workstation mode (ordinary and sudo authority, profile denial, confirmation threshold, closed `[targets]` rejection).
- [ ] Docs: update `docs/policy.md` and `docs/configuration.md` with a workstation `native_argv` example.

## 2. Scope custom tools cleanly to host groups

**Problem**

- In workstation mode, adding a custom tool to `[selection].allow` makes it available globally.
- Setting `profiles.<name>.selection.allow` replaces the profile's non-builtin catalog set rather than adding to workstation defaults (`src/config/profiles.rs:1220-1235`), so restricting a control-host tool to one group currently requires repeating it in `selection.deny` on every other profile (including `default_profile`).

**Options to evaluate**

- [ ] Add an optional `groups = ["..."]` field on `[tools.<name>]` (validating each name against declared `[[groups]]`, denying calls unless the host matches at least one listed group; mutually exclusive with or intersected with `targets`).
- [ ] Alternatively (or in addition), support additive profile selection (e.g. a built-in `workstation-defaults` preset or `extra_allow` key) so a profile can add host-specific tools on top of the workstation catalog without enumerating every catalog tool.

## 3. Optional / defaulted arguments for `native_argv`

**Problem**

- `CompiledBinding::compile` (`src/bindings/compiled.rs:1164`) currently requires `schema.required.len() == schema.properties.len()` (every property must be required), and `1261` requires a fixed `--` before any unrestricted string input.
- Wrapping real CLI workflows (e.g. `ansible-playbook` with optional `--tags`, `--skip-tags`, `--extra-vars`, `--check`, `--diff`, or `terraform plan` with optional `-target`) currently forces callers to pass placeholder values and push option parsing into a `/bin/sh -c` wrapper.

**Ideas**

- [ ] Allow optional properties in `native_argv` `input_schema` with conditional argv slots (e.g. `{ flag = "--tags", input = "tags" }` or `{ flag = "--check", when = "check" }` for boolean flags), omitted from `argv` when the input is absent/false.
- [ ] Validate option safety on flag-paired values (reject NUL bytes, optionally reject leading `-` unless passed as `--flag=value`).

## 4. Evaluate opt-in SSH agent forwarding for control hosts

**Problem**

- `src/ssh/mod.rs:15-17` unconditionally passes `ForwardAgent=no` and `ClearAllForwardings=yes`.
- On bastion / automation control hosts that fetch Git repositories over SSH using a forwarded local agent, `git fetch` fails with `Permission denied (publickey)` under Estus.

**Tradeoffs & design**

- [ ] Keep `ForwardAgent=no` as the strict default everywhere.
- [ ] Decide whether an explicit, opt-in `forward_agent = true` on a profile/target (refused in `--yolo` or default profiles, surfaced in `auth explain` and confirmation prompts) is justified versus keeping agent forwarding out of Estus and relying on HTTPS credential helpers on control hosts.
