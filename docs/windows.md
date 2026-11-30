# Running on Windows

Estus builds and runs natively on Windows with the `ssh.exe` that ships with
Windows (OpenSSH 7.8 or later) or any newer OpenSSH for Windows on `PATH`.
Targets are still Linux. Releases include an x64 wheel and an x64 zip; both
bring their own C runtime, so the Visual C++ redistributable is not needed.

```powershell
uv tool install estus    # or: pipx install estus
estus --version
```

Or download `estus-x86_64-pc-windows-msvc.zip` from a
[release](https://github.com/aw1cks/estus/releases), extract it anywhere and
run `estus-x86_64-pc-windows-msvc\bin\estus.exe`; it finds the catalog next to
itself. The binaries are not code-signed. `cargo install estus-mcp --locked`,
then `estus catalog install`, also works.

Most behavior matches Linux and macOS. The differences:

| Area | On Windows |
| --- | --- |
| SSH connections | Windows OpenSSH has no `ControlMaster`, so every tool call starts its own `ssh.exe` and authenticates again. Each target still runs at most four calls at once. |
| Connect timeout | `[limits].connect_timeout_secs` reaches each `ssh.exe` as `-o ConnectTimeout`, which replaces any `ConnectTimeout` in your SSH config. OpenSSH applies it to reaching the server; authentication counts against the call's own deadline. On Linux and macOS Estus bounds the whole master setup, authentication included, by `connect_timeout_secs`. |
| Failed connections | A call whose `ssh.exe` exits before authenticating fails with `ssh_connect_failed`, and one whose `ssh.exe` cannot start fails with `ssh_spawn_failed`; neither sets `remote_state_unknown`. Exit status 255 after authentication is reported as `connection_lost` with `remote_state_unknown=true`, because a remote command can exit 255 too. A call that times out or is cancelled, even while still connecting, also reports `remote_state_unknown=true`. |
| Remote file names | `inspect_directory` fails on a directory that contains a name that is not valid UTF-8, and `name_base64` always holds UTF-8. The SFTP client decodes names as UTF-8 on Windows. |
| Controller scripts | Enabling a `controller_script` tool makes the config fail to load. |
| `[quarantine].state_dir` | Estus does not check NTFS ownership or ACLs; see [Persistent quarantine](configuration.md#persistent-quarantine-quarantine). |
| Agent | `ssh_auth_sock` names an agent pipe such as `\\.\pipe\openssh-ssh-agent`. |
| Wheel launcher | The `estus.exe` the wheel installs is Python's wrapper, which starts the real `estus.exe` as a child with the same standard handles and exits with its status. Ending the wrapper ends Estus, so a process list shows both. |
| Ansible bundles | Build them on Linux, macOS or WSL: Ansible does not support Windows as a control node, so `estus bundle build` cannot run here. Estus on Windows uses a bundle built elsewhere like any other. |
