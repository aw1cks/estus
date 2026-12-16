//! Profile-driven user confirmation through elicitation. No SSH: the SSH
//! executable is `false` from `PATH`, so a confirmed call fails to connect.
use crate::stdio;
use stdio::*;

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

/// The workstation config every case uses, with `false` resolved from `PATH`:
/// `/usr/bin/false` does not exist in the Nix build sandbox.
fn config() -> Result<String> {
    let false_binary = std::env::split_paths(&std::env::var_os("PATH").context("PATH")?)
        .map(|directory| directory.join("false"))
        .find(|path| path.is_file())
        .context("false executable prerequisite")?;
    Ok(format!(
        "mode = 'workstation'\ndefault_profile = 'confirm'\n[ssh]\nexecutable = {:?}\n[profiles.confirm]\nextends = 'dev'\nrequire_confirmation_above = 'inspect'\n",
        false_binary.to_str().context("false path")?
    ))
}

/// The bundled catalog of this checkout, not whichever catalog an installed
/// estus would find.
fn catalog_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("catalog")
}

/// A server on `config` with this checkout's catalog. Shadows the shared
/// helper of the same name.
fn server_with_config(config: &str) -> Result<(Server, tempfile::TempDir)> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("operator.toml");
    std::fs::write(&path, config)?;
    let mut command = stdio::command(&["--config", path.to_str().context("config path")?]);
    command.env("ESTUS_CATALOG_ROOT", catalog_root());
    Ok((Server::from_command(command)?, directory))
}

async fn initialize_with(server: &mut Server, capabilities: Value) -> Result<()> {
    server
        .send(json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25", "capabilities": capabilities,
                "clientInfo": {"name": "confirmation-acceptance", "version": "1"}
            }
        }))
        .await?;
    server.response(1).await?;
    server
        .send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .await
}

/// The next frame carrying an `id`: a server request or a response.
async fn next_correlated(server: &mut Server) -> Result<Value> {
    loop {
        let (frame, _) = server.frame().await?.context("server closed stdout")?;
        if frame.get("id").is_some() {
            return Ok(frame);
        }
    }
}

fn exec_params(command: &str) -> Value {
    json!({"name": "exec_command", "arguments": {"host": "dev-01", "command": command}})
}

fn exec(id: u64) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": exec_params("true")})
}

fn error_code(response: &Value) -> &Value {
    &response["result"]["structuredContent"]["error"]["code"]
}

fn confirmations(stderr: &[u8]) -> Result<Vec<String>> {
    let mut outcomes = Vec::new();
    for line in stderr
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let record: Value = serde_json::from_slice(line)?;
        if record["event"] == "confirmation" {
            outcomes.push(record["outcome"].as_str().context("outcome")?.to_owned());
        }
    }
    Ok(outcomes)
}

#[tokio::test]
async fn elicitation_confirms_or_declines_calls_above_the_threshold() -> Result<()> {
    // An empty `elicitation` object is the pre-2025-11-25 spelling of form support.
    for capability in [json!({}), json!({"form": {}})] {
        confirm_or_decline(json!({ "elicitation": capability })).await?;
    }
    Ok(())
}

async fn confirm_or_decline(capabilities: Value) -> Result<()> {
    let (mut server, _directory) = server_with_config(&config()?)?;
    let scenario = async {
        initialize_with(&mut server, capabilities.clone()).await?;
        for (id, answer, confirmed) in [
            (2, json!({"action": "decline"}), false),
            (
                3,
                json!({"action": "accept", "content": {"confirm": false}}),
                false,
            ),
            (4, json!({"action": "cancel"}), false),
            (
                5,
                json!({"action": "accept", "content": {"confirm": true}}),
                true,
            ),
        ] {
            server.send(exec(id)).await?;
            let ask = next_correlated(&mut server).await?;
            ensure!(ask["method"] == "elicitation/create", "{ask}");
            ensure!(ask["params"]["mode"] == "form", "{ask}");
            ensure!(ask["params"]["requestedSchema"]["properties"]["confirm"]["type"] == "boolean");
            ensure!(ask["params"]["requestedSchema"]["properties"]["confirm"]["default"] == false);
            let message = ask["params"]["message"].as_str().context("message")?;
            ensure!(
                message.contains("exec_command") && message.contains("dev-01"),
                "{message}"
            );
            server
                .send(json!({"jsonrpc": "2.0", "id": ask["id"], "result": answer}))
                .await?;
            let response = server.response(id).await?;
            ensure!(
                (error_code(&response) == "policy_denied") != confirmed,
                "{id}: {response}"
            );
        }
        // An observe call stays below the threshold and is never prompted.
        server
            .send(json!({
                "jsonrpc": "2.0", "id": 6, "method": "tools/call",
                "params": {"name": "observe_stat", "arguments": {"host": "dev-01", "path": "/tmp"}}
            }))
            .await?;
        let observed = next_correlated(&mut server).await?;
        ensure!(observed["id"] == 6, "observe call was prompted: {observed}");
        ensure!(error_code(&observed) != "policy_denied", "{observed}");
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let finished = server.finish().await;
    scenario?;
    let (status, stderr) = finished?;
    ensure!(status.success());
    ensure!(confirmations(&stderr)? == ["declined", "declined", "declined", "accepted"]);
    Ok(())
}

#[tokio::test]
async fn clients_without_elicitation_are_denied_not_run() -> Result<()> {
    let (mut server, _directory) = server_with_config(&config()?)?;
    let scenario = async {
        initialize_with(&mut server, json!({})).await?;
        server.send(exec(2)).await?;
        let response = server.response(2).await?;
        ensure!(error_code(&response) == "policy_denied", "{response}");
        ensure!(
            response["result"]["structuredContent"]["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("does not support")),
            "{response}"
        );
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let finished = server.finish().await;
    scenario?;
    let (status, stderr) = finished?;
    ensure!(status.success());
    ensure!(confirmations(&stderr)? == ["unavailable"]);
    // The denial comes before the handler: nothing started and no SSH master.
    for line in stderr
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let record: Value = serde_json::from_slice(line)?;
        ensure!(
            record["event"] != "start" && record["event"] != "master_start",
            "denied call was dispatched: {record}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn input_required_confirmation_is_single_use_and_bound_to_the_call() -> Result<()> {
    let (mut server, _directory) = server_with_config(&config()?)?;
    let call = |id: u64, params: Value| {
        let mut request = modern_request(json!(id), "tools/call", params, MODERN_VERSION);
        request["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"] =
            json!({"elicitation": {"form": {}}});
        request
    };
    let accept = json!({"estus_confirm": {"action": "accept", "content": {"confirm": true}}});
    let scenario = async {
        let ask = |response: Value| -> Result<String> {
            ensure!(
                response["result"]["resultType"] == "input_required",
                "{response}"
            );
            let request = &response["result"]["inputRequests"]["estus_confirm"];
            ensure!(request["method"] == "elicitation/create", "{response}");
            Ok(response["result"]["requestState"]
                .as_str()
                .context("requestState")?
                .to_owned())
        };
        server.send(call(2, exec_params("true"))).await?;
        let state = ask(server.response(2).await?)?;

        let mut retry = exec_params("true");
        retry["inputResponses"] = accept.clone();
        retry["requestState"] = json!(state);
        server.send(call(3, retry.clone())).await?;
        let confirmed = server.response(3).await?;
        ensure!(
            confirmed["result"]["resultType"] != "input_required",
            "{confirmed}"
        );
        ensure!(error_code(&confirmed) != "policy_denied", "{confirmed}");

        // The same state cannot confirm a second call.
        server.send(call(4, retry)).await?;
        ensure!(error_code(&server.response(4).await?) == "policy_denied");

        // A confirmation covers only the arguments it was asked for.
        server.send(call(5, exec_params("true"))).await?;
        let state = ask(server.response(5).await?)?;
        let mut swapped = exec_params("rm -rf /srv/data");
        swapped["inputResponses"] = accept.clone();
        swapped["requestState"] = json!(state);
        server.send(call(6, swapped)).await?;
        ensure!(error_code(&server.response(6).await?) == "policy_denied");

        // Retrying with a requestState token but no inputResponses consumes
        // the token and declines instead of re-prompting in a loop.
        server.send(call(7, exec_params("true"))).await?;
        let state = ask(server.response(7).await?)?;
        let mut cancelled = exec_params("true");
        cancelled["requestState"] = json!(state);
        server.send(call(8, cancelled)).await?;
        let declined = server.response(8).await?;
        ensure!(
            declined["result"]["resultType"] != "input_required",
            "{declined}"
        );
        ensure!(error_code(&declined) == "policy_denied", "{declined}");
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let finished = server.finish().await;
    scenario?;
    let (status, stderr) = finished?;
    ensure!(status.success());
    ensure!(
        confirmations(&stderr)?
            == [
                "requested",
                "accepted",
                "declined",
                "requested",
                "declined",
                "requested",
                "declined"
            ]
    );
    Ok(())
}

fn server_with_args(config: &str, extra: &[&str]) -> Result<(Server, tempfile::TempDir)> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("operator.toml");
    std::fs::write(&path, config)?;
    let mut args = vec!["--config", path.to_str().context("config path")?];
    args.extend_from_slice(extra);
    let mut command = stdio::command(&args);
    command.env("ESTUS_CATALOG_ROOT", catalog_root());
    Ok((Server::from_command(command)?, directory))
}

#[tokio::test]
async fn time_waiting_for_the_user_is_not_charged_to_the_operation() -> Result<()> {
    let (mut server, _directory) = server_with_args(
        &format!("{}[limits]\noperation_timeout_secs = 1\n", config()?),
        &[],
    )?;
    let scenario = async {
        initialize_with(&mut server, json!({"elicitation": {"form": {}}})).await?;
        server.send(exec(2)).await?;
        let ask = next_correlated(&mut server).await?;
        ensure!(ask["method"] == "elicitation/create", "{ask}");
        // Longer than the whole operation budget.
        tokio::time::sleep(std::time::Duration::from_millis(2_000)).await;
        server
            .send(json!({
                "jsonrpc": "2.0", "id": ask["id"],
                "result": {"action": "accept", "content": {"confirm": true}}
            }))
            .await?;
        let response = server.response(2).await?;
        let code = error_code(&response);
        // The call reached SSH (which `/usr/bin/false` fails) instead of
        // timing out on a deadline that started before the prompt.
        ensure!(code != "timeout" && code != "policy_denied", "{response}");
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let finished = server.finish().await;
    scenario?;
    let (status, _) = finished?;
    ensure!(status.success());
    Ok(())
}

async fn auth_json(directory: &tempfile::TempDir, args: &[&str]) -> Result<Value> {
    let path = directory.path().join("operator.toml");
    let mut argv = vec!["--config", path.to_str().context("config path")?];
    argv.extend_from_slice(args);
    let output = stdio::command(&argv)
        .env("ESTUS_CATALOG_ROOT", catalog_root())
        .output()
        .await?;
    serde_json::from_slice(&output.stdout).with_context(|| format!("{argv:?}"))
}

#[tokio::test]
async fn external_mode_skips_the_prompt_but_not_the_policy() -> Result<()> {
    let (mut server, directory) = server_with_args(&config()?, &["--confirm-mode=external"])?;
    let scenario = async {
        initialize_with(&mut server, json!({"elicitation": {"form": {}}})).await?;
        server.send(exec(2)).await?;
        let response = next_correlated(&mut server).await?;
        ensure!(response["id"] == 2, "external mode prompted: {response}");
        ensure!(error_code(&response) != "policy_denied", "{response}");
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let finished = server.finish().await;
    scenario?;
    let (status, stderr) = finished?;
    ensure!(status.success());
    ensure!(confirmations(&stderr)? == ["external"]);

    // A client plugin reads the same answer whichever mode the server runs in.
    for mode in [&["--confirm-mode=external"][..], &[][..]] {
        let can_i = |tool: &'static str| {
            let mut args = mode.to_vec();
            args.extend(["auth", "can-i", "--json", "--", tool, "dev-01"]);
            args
        };
        let exec = auth_json(&directory, &can_i("exec_command")).await?;
        ensure!(exec["allowed"] == true, "{exec}");
        ensure!(exec["tier"] == "exec", "{exec}");
        ensure!(exec["requires_confirmation"] == true, "{exec}");
        ensure!(
            exec["confirmation_source"] == "default_profile -> profile \"confirm\"",
            "{exec}"
        );
        ensure!(exec["matched"][0]["profile"] == "confirm", "{exec}");
        let stat = auth_json(&directory, &can_i("observe_stat")).await?;
        ensure!(
            stat["allowed"] == true && stat["requires_confirmation"] == false,
            "{stat}"
        );
        ensure!(stat["confirmation_source"].is_null(), "{stat}");

        let mut args = mode.to_vec();
        args.extend(["auth", "explain", "--json", "dev-01"]);
        let explain = auth_json(&directory, &args).await?;
        ensure!(
            explain["effective"]["require_confirmation_above"] == "inspect",
            "{explain}"
        );
        let confirmed = explain["tools"]["requires_confirmation"]
            .as_array()
            .context("requires_confirmation")?;
        ensure!(confirmed.contains(&json!("exec_command")), "{explain}");
        ensure!(!confirmed.contains(&json!("observe_stat")), "{explain}");
    }
    Ok(())
}

#[tokio::test]
async fn external_mode_for_one_client_still_prompts_every_other_client() -> Result<()> {
    // This file's client reports `clientInfo.name = "confirmation-acceptance"`.
    for (mode, trusted) in [
        ("--confirm-mode=external:confirmation-acceptance", true),
        ("--confirm-mode=external:some-other-client", false),
    ] {
        let (mut server, _directory) = server_with_args(&config()?, &[mode])?;
        let scenario = async {
            initialize_with(&mut server, json!({"elicitation": {"form": {}}})).await?;
            server.send(exec(2)).await?;
            let first = next_correlated(&mut server).await?;
            if trusted {
                ensure!(first["id"] == 2, "{mode} prompted: {first}");
            } else {
                ensure!(
                    first["method"] == "elicitation/create",
                    "{mode} skipped the prompt: {first}"
                );
                server
                    .send(json!({
                        "jsonrpc": "2.0", "id": first["id"],
                        "result": {"action": "decline"}
                    }))
                    .await?;
                let response = server.response(2).await?;
                ensure!(error_code(&response) == "policy_denied", "{response}");
            }
            Ok::<_, anyhow::Error>(())
        }
        .await;
        let finished = server.finish().await;
        scenario?;
        let (status, stderr) = finished?;
        ensure!(status.success());
        let expected: &[&str] = if trusted {
            &["external"]
        } else {
            &["declined"]
        };
        ensure!(confirmations(&stderr)? == expected, "{mode}");
    }
    let rejected = stdio::command(&["--confirm-mode=external:", "config", "check"])
        .output()
        .await?;
    ensure!(rejected.status.code() == Some(2));
    Ok(())
}

#[tokio::test]
async fn malformed_or_policy_denied_calls_are_refused_without_prompting() -> Result<()> {
    let cfg = format!(
        "{}[profiles.limited]\nextends = 'prod-change'\nrequire_confirmation_above = 'inspect'\n[[groups]]\nname = 'limited'\nmatch_hosts = ['locked-*']\n",
        config()?
    );
    let (mut server, _directory) = server_with_config(&cfg)?;
    let scenario = async {
        initialize_with(&mut server, json!({"elicitation": {"form": {}}})).await?;
        // 1. Unknown argument field (fails schema validation) must not prompt.
        server
            .send(json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {
                    "name": "exec_command",
                    "arguments": {"host": "dev-01", "command": "true", "injected": "x"}
                }
            }))
            .await?;
        let malformed = next_correlated(&mut server).await?;
        ensure!(malformed["id"] == 2, "malformed call prompted: {malformed}");
        ensure!(malformed.get("error").is_some(), "{malformed}");

        // 2. Call whose tier <= max_tier (change <= change) but capability is
        //    disabled (prod-change sets file_write = false) must not prompt.
        server
            .send(json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {
                    "name": "change_file_write",
                    "arguments": {"host": "locked-01", "path": "/tmp/x", "content": "hi"}
                }
            }))
            .await?;
        let denied = next_correlated(&mut server).await?;
        ensure!(
            denied["id"] == 3,
            "capability-denied call prompted: {denied}"
        );
        ensure!(error_code(&denied) == "policy_denied", "{denied}");
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let finished = server.finish().await;
    scenario?;
    let (status, stderr) = finished?;
    ensure!(status.success());
    ensure!(
        confirmations(&stderr)?.is_empty(),
        "unexpected confirmation audit: {:?}",
        confirmations(&stderr)?
    );
    Ok(())
}

fn clear_call(id: u64) -> Value {
    json!({
        "jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": {"name": "change_target_quarantine_clear", "arguments": {
            "host": "dev-01", "acknowledge_remote_state_reconciled": true
        }}
    })
}
/// A config whose profile sets no confirmation threshold: only the quarantine
/// rule can ask.
fn config_without_profiles() -> Result<String> {
    Ok(config()?.replace("require_confirmation_above = 'inspect'\n", ""))
}

#[tokio::test]
async fn quarantine_clear_is_always_confirmed_even_without_profiles() -> Result<()> {
    let (mut server, _directory) = server_with_config(&config_without_profiles()?)?;
    let scenario = async {
        initialize_with(&mut server, json!({"elicitation": {"form": {}}})).await?;
        server.send(clear_call(2)).await?;
        let ask = next_correlated(&mut server).await?;
        ensure!(ask["method"] == "elicitation/create", "{ask}");
        let message = ask["params"]["message"].as_str().context("message")?;
        ensure!(
            message.contains("change_target_quarantine_clear"),
            "{message}"
        );
        ensure!(
            message.contains("always needs the user's confirmation"),
            "{message}"
        );
        server
            .send(json!({"jsonrpc": "2.0", "id": ask["id"], "result": {"action": "decline"}}))
            .await?;
        let declined = server.response(2).await?;
        ensure!(error_code(&declined) == "policy_denied", "{declined}");
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let finished = server.finish().await;
    scenario?;
    let (status, stderr) = finished?;
    ensure!(status.success());
    ensure!(confirmations(&stderr)? == ["declined"]);
    Ok(())
}

#[tokio::test]
async fn quarantine_clear_without_elicitation_is_denied_with_recovery_advice() -> Result<()> {
    let (mut server, _directory) = server_with_config(&config_without_profiles()?)?;
    let scenario = async {
        initialize_with(&mut server, json!({})).await?;
        server.send(clear_call(2)).await?;
        let denied = server.response(2).await?;
        ensure!(error_code(&denied) == "policy_denied", "{denied}");
        let text = denied["result"]["structuredContent"]["error"]["message"]
            .as_str()
            .context("message")?;
        ensure!(text.contains("estus quarantine clear"), "{text}");
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let finished = server.finish().await;
    scenario?;
    let (status, stderr) = finished?;
    ensure!(status.success());
    ensure!(confirmations(&stderr)? == ["unavailable"]);
    Ok(())
}

#[tokio::test]
async fn quarantine_clear_in_external_mode_is_not_prompted_and_can_i_requires_confirmation()
-> Result<()> {
    let cfg = config_without_profiles()?;
    let (mut server, directory) = server_with_args(&cfg, &["--confirm-mode=external"])?;
    let scenario = async {
        initialize_with(&mut server, json!({"elicitation": {"form": {}}})).await?;
        server.send(clear_call(2)).await?;
        let response = next_correlated(&mut server).await?;
        ensure!(response["id"] == 2, "external mode prompted: {response}");
        ensure!(error_code(&response) != "policy_denied", "{response}");
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let finished = server.finish().await;
    scenario?;
    let (status, stderr) = finished?;
    ensure!(status.success());
    ensure!(confirmations(&stderr)? == ["external"]);

    let can_i = auth_json(
        &directory,
        &[
            "auth",
            "can-i",
            "--json",
            "--",
            "change_target_quarantine_clear",
            "dev-01",
        ],
    )
    .await?;
    ensure!(can_i["allowed"] == true, "{can_i}");
    ensure!(can_i["requires_confirmation"] == true, "{can_i}");
    Ok(())
}
