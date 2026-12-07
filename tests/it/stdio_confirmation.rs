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
            (
                4,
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
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {"name": "observe_stat", "arguments": {"host": "dev-01", "path": "/tmp"}}
            }))
            .await?;
        let observed = next_correlated(&mut server).await?;
        ensure!(observed["id"] == 5, "observe call was prompted: {observed}");
        ensure!(error_code(&observed) != "policy_denied", "{observed}");
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let finished = server.finish().await;
    scenario?;
    let (status, stderr) = finished?;
    ensure!(status.success());
    ensure!(confirmations(&stderr)? == ["declined", "declined", "accepted"]);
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
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let finished = server.finish().await;
    scenario?;
    let (status, stderr) = finished?;
    ensure!(status.success());
    ensure!(confirmations(&stderr)? == ["accepted", "declined", "declined"]);
    Ok(())
}
