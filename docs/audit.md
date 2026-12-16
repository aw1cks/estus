# Audit records

Estus writes one JSON line per audit event. Records go to stderr by default.
Your MCP client may discard the server's stderr, so add a file or journald sink
if you need to keep them.

## What is recorded

| `event` | When |
| --- | --- |
| `start`, `finish`, `reject` | A tool call is accepted, ends, or is refused before it runs. Carries `tool`, `host`, `request_id`, `identity_role`, `duration_ms`, `error_code` and related fields. A failed SSH connection also carries `connect_reason`, one of the fixed reasons in [Tool results](tools/results.md#ssh_connect_failed-reasons); never ssh's own text. |
| `confirmation` | A call that needs confirmation was confirmed or denied. |
| `target_quarantine`, `cleanup_quarantine` | A target or the local cleanup queue was quarantined or cleared. `cleared_offline` marks a clear made by `estus quarantine clear` while no server ran. |
| `ssh_master` | Estus started an SSH ControlMaster. See [Matching sshd logins](#matching-sshd-logins). |
| `master_start`, `master_finish`, `master_error` | ControlMaster lifecycle, with the local control socket path. |
| `config_warning`, `error`, `diagnostic_loss` | Startup warnings and failures, and dropped records. |

A `start` record also carries `preview` when the call consumed a preview under
`require_preview`: `qualified` when the catalog's remote pre-state was checked,
`declared` when the operator declared the dry run and nothing observed the
target. The field is absent when no preview was consumed.

Records never contain file contents or tool output. By default they don't
contain call arguments either (so no command text); set
[`arguments`](#sinks) to record them in the file and journald sinks.

## IDs

Every record has `process_id`: a UUID generated when the server starts.
Every record of a tool call also has `call_id`: a UUID generated for that call.
`request_id` is the MCP request id. It restarts at 1 in every client session,
so it is not unique across runs; use `call_id` to join records.

`ssh_master` has no `call_id` of its own. Its `launch_call_id` names the call
that happened to start the master. Later calls reuse the master.

## Sinks

```toml
[audit]
file = "/var/log/estus/audit.jsonl"
journald = true
```

| Key | Default | What it does |
| --- | --- | --- |
| `file` | Unset | Appends each record as one line. Estus creates the file with mode `0600` and refuses symlinks; an existing regular file keeps its mode (and emits a `config_warning` if world-accessible). A relative path is resolved against the configuration file's directory. Estus does not call `fsync`. |
| `journald` | `false` | Sends each record to `/run/systemd/journal/socket` with `SYSLOG_IDENTIFIER=estus`, the JSON line as `MESSAGE`, and the fields `ESTUS_CALL_ID`, `ESTUS_PROCESS_ID`, `ESTUS_EVENT`, `ESTUS_TOOL` and `ESTUS_HOST` where the record has them. Linux only; on other platforms it is a configuration error. |
| `arguments` | `"none"` | What `start` and `reject` records in the file and journald sinks say about the call's arguments. `"digest"` adds `arguments_sha256`, a SHA-256 of the arguments as canonical JSON (keys sorted, compact). `"full"` adds `arguments` itself when the record still fits 4 KiB, and otherwise `arguments_sha256` with `arguments_truncated: true`. Stderr never carries argument data. Needs `file` or `journald`. |

stderr stays on. These keys only add destinations, so a shared configuration
file can set them. If Estus cannot open the file or reach the journald socket,
it exits at startup with an `invalid_config` error naming `audit.file` or
`audit.journald`.

`arguments = "full"` stores whatever the agent passed, including file contents
and secrets in commands, so protect the file like a shell history. A digest of
a short command can be guessed by trying candidates; it proves what ran, it
doesn't hide it.

Writing never blocks a request. Records go through a queue of 64 records of at
most 4 KiB each. If the queue is full, a record is too large, or a sink fails,
Estus drops the record and later writes `{"event":"diagnostic_loss","dropped_records":N}`.
Stderr has its own queue of 64 records: if the client stops reading stderr,
stderr drops records and reports the count once it drains, while the file and
journald sinks keep receiving every record.
Records are best effort, not a guaranteed log.

## Matching target activity

Estus passes the `call_id` to the target:

- Catalog tools run through the native payload bootstrap. It sets
  `ESTUS_CALL_ID` in the collector's environment, and writes one journald entry
  on the target (`SYSLOG_IDENTIFIER=estus`, `ESTUS_CALL_ID`, `ESTUS_TOOL`) if
  `/run/systemd/journal/socket` exists. On the target:

  ```sh
  journalctl ESTUS_CALL_ID=<call_id>
  ```

- `exec_command`, `exec_argv` and `exec_sudo` set `ESTUS_CALL_ID` in the
  remote command's environment. They write no journal entry, because that would
  need an extra program on every target. For `exec_sudo` the variable reaches
  `sudo` only; sudo's default `env_reset` removes it from the elevated command.

The target-side entry is written by the account Estus connects as. It helps you
find the activity. It is not evidence: anyone who can run as that account can
write or forge such entries. Treat the controller's records as the audit trail.

## Matching sshd logins

`ssh_master` records the logical `target`, the local ssh `pid`, `started_ms`
(Unix milliseconds) and `control_path`, the unique master directory and socket
name (such as `sm-XXXXXX/c`). Like every record, it leaves out the resolved SSH destination, since
stderr reaches the MCP client. Compare `started_ms` with the `Accepted
publickey` line in that target's `sshd` log. All calls to that target that
reuse the master share the login.
