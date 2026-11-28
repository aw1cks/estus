# Running on Windows

Estus builds and runs natively on Windows with the `ssh.exe` that ships with
Windows (OpenSSH 7.8 or later) or any newer OpenSSH for Windows on `PATH`.
Targets are still Linux. There are no prebuilt Windows binaries or wheels yet;
install with `cargo install estus-mcp --locked`, then `estus catalog install`.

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
