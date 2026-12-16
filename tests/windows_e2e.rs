//! Windows end-to-end: estus.exe over MCP stdio, through Windows' own ssh.exe,
//! against a Linux target. CI provides the target in WSL2 with
//! scripts/windows-e2e.sh, which sets ESTUS_E2E_SSH_CONFIG to an OpenSSH
//! config defining `estus-target` (reachable, user `estus`) and
//! `estus-refused` (nothing listening). ESTUS_E2E_ESTUS names another
//! estus.exe to test, such as a release build; unset, it is this build's.
#![cfg(windows)]

use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use rmcp::{
    RoleClient, ServiceExt,
    model::{CallToolRequestParams, CallToolResult},
    service::RunningService,
    transport::TokioChildProcess,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::{io::AsyncReadExt, process::Command, task::JoinHandle, time::timeout};

const SSH: &str = r"C:\Windows\System32\OpenSSH\ssh.exe";
const CLEANUP: Duration = Duration::from_secs(10);

fn estus() -> Command {
    let executable = std::env::var_os("ESTUS_E2E_ESTUS")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_estus")), PathBuf::from);
    let mut command = Command::new(executable);
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("ESTUS_") {
            command.env_remove(name);
        }
    }
    command.kill_on_drop(true);
    command
}

fn ssh_config() -> Result<PathBuf> {
    Ok(PathBuf::from(
        std::env::var_os("ESTUS_E2E_SSH_CONFIG").context("set ESTUS_E2E_SSH_CONFIG")?,
    ))
}

/// A config file, quarantine state and catalog private to one test.
struct Fixture {
    dir: TempDir,
}

impl Fixture {
    async fn new() -> Result<Self> {
        let ssh_config = ssh_config()?;
        let dir = tempfile::tempdir()?;
        let catalog = dir.path().join("catalog");
        let status = estus()
            .args(["catalog", "install", "--dir"])
            .arg(&catalog)
            .stdout(Stdio::null())
            .status()
            .await?;
        ensure!(status.success(), "catalog install failed: {status}");
        std::fs::create_dir(dir.path().join("quarantine"))?;
        let toml = |path: &Path| toml::Value::String(path.to_string_lossy().into_owned());
        let config = format!(
            r#"
mode = "headless"
capabilities = {{ named = true, file_read = true, file_write = true, exec = true }}

[ssh]
executable = {ssh}
config_file = {config}

[catalog]
root = {catalog}

[quarantine]
state_dir = {state}

[selection]
presets = ["linux-health"]

[targets.wsl]
ssh_host = "estus-target"

[targets.refused]
ssh_host = "estus-refused"

[automation.targets.wsl]
destination = "estus-target"
python = "/usr/bin/python3"

# Every target a catalog payload tool can name needs an automation mapping.
[automation.targets.refused]
destination = "estus-refused"
python = "/usr/bin/python3"
"#,
            ssh = toml(Path::new(SSH)),
            config = toml(&ssh_config),
            catalog = toml(&catalog),
            state = toml(&dir.path().join("quarantine")),
        );
        std::fs::write(dir.path().join("estus.toml"), config)?;
        Ok(Self { dir })
    }

    fn config(&self) -> PathBuf {
        self.dir.path().join("estus.toml")
    }

    async fn client(&self) -> Result<Client> {
        let mut command = estus();
        command.arg("--config").arg(self.config());
        Client::start(command).await
    }

    /// A client whose server trusts the caller's own approval, so it may clear a
    /// quarantine without an elicitation-capable client.
    async fn external_client(&self) -> Result<Client> {
        let mut command = estus();
        command
            .arg("--config")
            .arg(self.config())
            .arg("--confirm-mode=external");
        Client::start(command).await
    }

    /// `estus doctor` for one target: its success and the target's report.
    async fn doctor(&self, target: &str) -> Result<(bool, Value)> {
        let output = estus()
            .arg("--config")
            .arg(self.config())
            .args(["doctor", "--target", target])
            .output()
            .await?;
        let report: Value = serde_json::from_slice(&output.stdout).with_context(|| {
            format!(
                "doctor report: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        })?;
        Ok((output.status.success(), report["targets"][0].clone()))
    }
}

/// Estus tells a failed connection from a remote exit 255 by Windows' ssh.exe
/// writing "Authenticated to" to its `-E` log at VERBOSE once, and only once, a
/// login succeeds.
#[test]
#[ignore = "needs the WSL2 target from scripts/windows-e2e.sh"]
fn ssh_exe_logs_authentication_only_after_a_login() -> Result<()> {
    let config = ssh_config()?;
    let dir = tempfile::tempdir()?;
    let ssh = |name: &str, extra: &[&str], host: &str, command: &str| -> Result<(i32, String)> {
        let log = dir.path().join(format!("{name}.log"));
        let status = std::process::Command::new(SSH)
            .arg("-E")
            .arg(&log)
            .args(["-o", "LogLevel=VERBOSE", "-o", "BatchMode=yes", "-F"])
            .arg(&config)
            .args(extra)
            .args(["--", host, command])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status()?;
        Ok((
            status.code().context("ssh.exe exit code")?,
            std::fs::read_to_string(&log).unwrap_or_default(),
        ))
    };
    let authenticated = |log: &str| log.contains("Authenticated to ");

    let (code, log) = ssh("ok", &[], "estus-target", "true")?;
    assert_eq!(code, 0, "{log}");
    assert!(authenticated(&log), "{log}");
    let (code, log) = ssh("remote-255", &[], "estus-target", "exit 255")?;
    assert_eq!(code, 255, "{log}");
    assert!(authenticated(&log), "{log}");
    let (code, log) = ssh("refused", &[], "estus-refused", "true")?;
    assert_eq!(code, 255, "{log}");
    assert!(!authenticated(&log), "{log}");
    // ssh.exe rejects a bad option before it opens the log.
    let (code, log) = ssh(
        "bad-option",
        &["-o", "NoSuchOption=1"],
        "estus-target",
        "true",
    )?;
    assert_eq!(code, 255);
    assert!(log.is_empty(), "{log}");
    Ok(())
}

#[tokio::test]
#[ignore = "needs the WSL2 target from scripts/windows-e2e.sh"]
async fn doctor_proves_the_login_and_reports_an_unreachable_target() -> Result<()> {
    let fixture = Fixture::new().await?;
    let (ok, report) = fixture.doctor("wsl").await?;
    assert!(ok, "{report}");
    assert_eq!(report["ssh"]["status"], "passed", "{report}");
    assert_eq!(report["sftp"]["status"], "passed", "{report}");

    let (ok, report) = fixture.doctor("refused").await?;
    assert!(!ok, "{report}");
    assert_eq!(report["ssh"]["status"], "failed", "{report}");
    assert_eq!(
        report["ssh"]["error_code"], "ssh_connect_failed",
        "{report}"
    );
    assert_eq!(report["sftp"]["status"], "not_tested", "{report}");
    Ok(())
}

struct Client {
    service: RunningService<RoleClient, ()>,
    stderr: JoinHandle<String>,
}

impl Client {
    async fn start(command: Command) -> Result<Self> {
        let (transport, stderr) = TokioChildProcess::builder(command)
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stderr = stderr.context("server stderr")?;
        let stderr = tokio::spawn(async move {
            let mut text = String::new();
            let _ = stderr.read_to_string(&mut text).await;
            text
        });
        let service = match timeout(Duration::from_secs(20), ().serve(transport)).await {
            Ok(Ok(service)) => service,
            failed => {
                let stderr = timeout(CLEANUP, stderr).await.ok().and_then(Result::ok);
                bail!("MCP initialize failed: {failed:?}\nserver stderr: {stderr:?}");
            }
        };
        Ok(Self { service, stderr })
    }

    /// The tool's `{data, error}` envelope.
    async fn call(&self, name: &str, arguments: Value) -> Result<Value> {
        let seconds = arguments["timeout_secs"].as_u64().unwrap_or(60);
        let params = CallToolRequestParams::new(name.to_owned())
            .with_arguments(arguments.as_object().context("object arguments")?.clone());
        let result: CallToolResult = timeout(
            Duration::from_secs(seconds + 15),
            self.service.call_tool(params),
        )
        .await
        .with_context(|| format!("{name} exceeded its timeout"))??;
        let value = result
            .structured_content
            .with_context(|| format!("{name}: no structuredContent"))?;
        ensure!(
            result.is_error.unwrap_or(false) == !value["error"].is_null(),
            "{name}: isError disagrees with the envelope: {value}"
        );
        Ok(value)
    }

    async fn stop(self) -> Result<String> {
        let mut service = self.service;
        timeout(CLEANUP, service.close())
            .await
            .context("server shutdown timed out")??;
        Ok(timeout(CLEANUP, self.stderr).await??)
    }
}

fn error_code(reply: &Value) -> Option<&str> {
    reply["error"]["code"].as_str()
}

fn remote_state_unknown(reply: &Value) -> bool {
    reply["error"]["remote_state_unknown"].as_bool() == Some(true)
}

/// A remote path unique to this run.
fn scratch(name: &str) -> String {
    format!("/tmp/estus-e2e-{name}-{}", std::process::id())
}

#[tokio::test]
#[ignore = "needs the WSL2 target from scripts/windows-e2e.sh"]
async fn commands_keep_streams_exit_codes_stdin_and_argument_boundaries() -> Result<()> {
    let fixture = Fixture::new().await?;
    let client = fixture.client().await?;

    let reply = client
        .call(
            "exec_command",
            json!({"host": "wsl", "command": "printf out; printf err >&2; exit 3"}),
        )
        .await?;
    assert_eq!(reply["data"]["stdout"], "out", "{reply}");
    assert_eq!(reply["data"]["stderr"], "err", "{reply}");
    assert_eq!(reply["data"]["exit_code"], 3, "{reply}");
    assert_eq!(error_code(&reply), Some("command_failed"), "{reply}");

    let reply = client
        .call(
            "exec_command",
            json!({"host": "wsl", "command": "cat", "stdin": "through stdin\n"}),
        )
        .await?;
    assert_eq!(reply["data"]["stdout"], "through stdin\n", "{reply}");

    // Every argument crosses Rust's CreateProcess quoting, ssh.exe's argv
    // parsing and the remote shell as one POSIX-quoted string.
    let arguments = ["it's", "a b", "$(id)", "\"x\" \\y", "", "ü€"];
    let mut argv = vec!["/usr/bin/printf".to_owned(), "%s|".to_owned()];
    argv.extend(arguments.iter().map(|argument| (*argument).to_owned()));
    let reply = client
        .call("exec_argv", json!({"host": "wsl", "argv": argv}))
        .await?;
    let expected: String = arguments
        .iter()
        .map(|argument| format!("{argument}|"))
        .collect();
    assert_eq!(reply["data"]["stdout"], expected, "{reply}");
    assert!(reply["error"].is_null(), "{reply}");

    client.stop().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "needs the WSL2 target from scripts/windows-e2e.sh"]
async fn files_round_trip_over_sftp() -> Result<()> {
    let fixture = Fixture::new().await?;
    let client = fixture.client().await?;
    let dir = scratch("files");
    let file = format!("{dir}/notes.txt");
    let moved = format!("{dir}/moved.txt");

    let ok = |reply: &Value| assert!(reply["error"].is_null(), "{reply}");
    ok(&client
        .call("change_mkdir", json!({"host": "wsl", "path": dir}))
        .await?);
    ok(&client
        .call(
            "change_file_write",
            json!({"host": "wsl", "path": file, "content": "first\n"}),
        )
        .await?);
    ok(&client
        .call(
            "change_file_replace",
            json!({"host": "wsl", "path": file, "content": "second ü\n", "overwrite": true}),
        )
        .await?);
    let read = client
        .call("inspect_file", json!({"host": "wsl", "path": file}))
        .await?;
    assert_eq!(read["data"]["content"], "second ü\n", "{read}");
    ok(&client
        .call(
            "change_rename",
            json!({"host": "wsl", "source": file, "destination": moved, "overwrite": true}),
        )
        .await?);
    let listing = client
        .call("inspect_directory", json!({"host": "wsl", "path": dir}))
        .await?;
    let names: Vec<_> = listing["data"]["entries"]
        .as_array()
        .context("entries")?
        .iter()
        .filter_map(|entry| entry["name"].as_str())
        .collect();
    assert_eq!(names, ["moved.txt"], "{listing}");
    let stat = client
        .call("observe_stat", json!({"host": "wsl", "path": moved}))
        .await?;
    assert_eq!(stat["data"]["size"], "second ü\n".len(), "{stat}");
    ok(&client
        .call("change_file_remove", json!({"host": "wsl", "path": moved}))
        .await?);
    ok(&client
        .call(
            "change_directory_remove",
            json!({"host": "wsl", "path": dir}),
        )
        .await?);

    client.stop().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "needs the WSL2 target from scripts/windows-e2e.sh"]
async fn payload_collectors_run_through_ssh_exe() -> Result<()> {
    let fixture = Fixture::new().await?;
    let client = fixture.client().await?;
    let reply = client
        .call("observe_memory", json!({"host": "wsl", "inputs": {}}))
        .await?;
    assert!(reply["error"].is_null(), "{reply}");
    // The collector's projection pins `system` to the Linux procfs view.
    assert!(
        reply["data"].to_string().contains(r#""system":"Linux""#),
        "{reply}"
    );
    client.stop().await?;
    Ok(())
}

/// Nothing reached the target, so nothing may be quarantined: commands, file
/// operations and payloads all report the failed connection as such.
#[tokio::test]
#[ignore = "needs the WSL2 target from scripts/windows-e2e.sh"]
async fn unreachable_targets_fail_without_quarantine() -> Result<()> {
    let fixture = Fixture::new().await?;
    let client = fixture.client().await?;
    for _ in 0..2 {
        let reply = client
            .call(
                "exec_command",
                json!({"host": "refused", "command": "true"}),
            )
            .await?;
        assert_eq!(error_code(&reply), Some("ssh_connect_failed"), "{reply}");
        assert!(!remote_state_unknown(&reply), "{reply}");
    }
    let reply = client
        .call(
            "change_file_write",
            json!({"host": "refused", "path": scratch("refused"), "content": "x"}),
        )
        .await?;
    assert_eq!(error_code(&reply), Some("ssh_connect_failed"), "{reply}");
    assert!(!remote_state_unknown(&reply), "{reply}");
    client.stop().await?;
    Ok(())
}

/// A remote command's own exit 255 is indistinguishable from a dropped
/// connection, so it quarantines the target, and the quarantine survives a
/// restart through the Windows state directory until it is cleared.
#[tokio::test]
#[ignore = "needs the WSL2 target from scripts/windows-e2e.sh"]
async fn remote_exit_255_quarantines_until_cleared_across_restarts() -> Result<()> {
    let fixture = Fixture::new().await?;
    let client = fixture.client().await?;
    let reply = client
        .call(
            "exec_command",
            json!({"host": "wsl", "command": "exit 255"}),
        )
        .await?;
    assert_eq!(error_code(&reply), Some("connection_lost"), "{reply}");
    assert!(remote_state_unknown(&reply), "{reply}");
    client.stop().await?;

    let client = fixture.external_client().await?;
    let blocked = client
        .call("exec_command", json!({"host": "wsl", "command": "true"}))
        .await?;
    assert_eq!(
        error_code(&blocked),
        Some("target_quarantined"),
        "{blocked}"
    );
    let cleared = client
        .call(
            "change_target_quarantine_clear",
            json!({"host": "wsl", "acknowledge_remote_state_reconciled": true}),
        )
        .await?;
    assert_eq!(cleared["data"]["cleared"], true, "{cleared}");
    let reply = client
        .call("exec_command", json!({"host": "wsl", "command": "true"}))
        .await?;
    assert!(reply["error"].is_null(), "{reply}");
    client.stop().await?;
    Ok(())
}

/// A deadline kills ssh.exe and leaves the remote state unknown.
#[tokio::test]
#[ignore = "needs the WSL2 target from scripts/windows-e2e.sh"]
async fn deadlines_stop_the_channel_and_leave_state_unknown() -> Result<()> {
    let fixture = Fixture::new().await?;
    let client = fixture.client().await?;
    let reply = client
        .call(
            "exec_command",
            json!({"host": "wsl", "command": "sleep 60", "timeout_secs": 2}),
        )
        .await?;
    assert_eq!(error_code(&reply), Some("timeout"), "{reply}");
    assert!(remote_state_unknown(&reply), "{reply}");
    client.stop().await?;
    Ok(())
}
