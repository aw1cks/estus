use crate::{catalog, payload};
use anyhow::{Result, ensure};
use serde_json::json;

fn call(function: &str, args: serde_json::Value) -> Result<serde_json::Value> {
    payload::call("observe_network_device", function, args)?
        .get("ok")
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("{function} raised"))
}

#[test]
fn drvinfo_maps_to_text_and_boolean_facts() -> Result<()> {
    let info = json!({
        "driver": "virtio_net", "version": "1.0.0", "fw-version": "", "bus-info": "0000:00:03.0",
        "erom-version": "", "n-priv-flags": 0, "n-stats": 22, "testinfo-len": 0,
        "eedump-len": 0, "regdump-len": 0
    });
    let result = call("map_drvinfo", json!([info]))?;
    ensure!(
        result[0]
            == json!({
                "driver": "virtio_net", "version": "1.0.0", "bus_info": "0000:00:03.0",
                "supports_statistics": true, "supports_test": false, "supports_eeprom_access": false,
                "supports_register_dump": false, "supports_priv_flags": false
            }),
        "drvinfo mapping: {result}"
    );
    ensure!(
        result[1] == json!(["firmware_version", "expansion_rom_version"]),
        "empty text fields are unavailable, not empty strings: {result}"
    );
    Ok(())
}

#[test]
fn nothing_reported_means_everything_unavailable() -> Result<()> {
    let result = call("map_drvinfo", json!([{}]))?;
    ensure!(
        result[0] == json!({}),
        "no values without drvinfo: {result}"
    );
    ensure!(
        result[1].as_array().map(Vec::len) == Some(10),
        "all ten fields must be named unavailable: {result}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_VM and pinned Runner runtime"]
async fn observe_network_device() -> Result<()> {
    let guest = catalog::Guest::start().await?;
    let result: Result<()> = async {
        let binding = guest.binding("observe_network_device", json!({})).await?;
        binding.reject(json!({"unexpected":true})).await?;
        binding.reject(json!({"interface":"bad;selector"})).await?;
        let envelope = binding.call(json!({"interface":"eth0"})).await?;
        let value = catalog::projection(&envelope)?;
        let observed = guest.shell("ethtool -i eth0").await?;
        ensure!(
            observed.status.success(),
            "positive driver capability required"
        );
        let text = String::from_utf8(observed.stdout)?;
        let field = text
            .lines()
            .filter_map(|l| l.trim().split_once(':'))
            .rfind(|(k, _)| k.to_lowercase().replace([' ', '-'], "_") == "driver")
            .map(|(_, v)| v.trim())
            .ok_or_else(|| anyhow::anyhow!("missing independent field"))?;
        ensure!(
            value["supported"] == true
                && value["structured"] == true
                && value["values"]["driver"] == field,
            "driver value differs"
        );
        ensure!(
            value["values"]["supports_statistics"].is_boolean(),
            "support flags are booleans"
        );
        let absent = binding.call(json!({"interface":"lo"})).await?;
        let absent = catalog::projection(&absent)?;
        ensure!(
            absent["supported"] == false
                || absent["values"].as_object().is_some_and(|v| !v.is_empty()),
            "loopback capability must be explicit"
        );
        Ok(())
    }
    .await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}
