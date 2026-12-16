use crate::{catalog, payload};
use anyhow::{Result, ensure};
use serde_json::json;

fn call(function: &str, args: serde_json::Value) -> Result<serde_json::Value> {
    payload::call("observe_nic", function, args)?
        .get("ok")
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("{function} raised"))
}

#[test]
fn channels_use_netlink_count_names() -> Result<()> {
    let reply = json!({"channels": {
        "rx-max": 0, "tx-max": 0, "other-max": 1, "combined-max": 8,
        "rx-count": 0, "tx-count": 0, "other-count": 1, "combined-count": 4
    }});
    ensure!(
        call("map_values", json!(["channels", reply]))?
            == json!([{
                "maximum_rx": 0, "maximum_tx": 0, "maximum_other": 1, "maximum_combined": 8,
                "current_rx": 0, "current_tx": 0, "current_other": 1, "current_combined": 4
            }, []]),
        "channel counts must map straight from the netlink attributes"
    );
    Ok(())
}

#[test]
fn unreported_attributes_are_unavailable_not_zero() -> Result<()> {
    let reply = json!({"rings": {"rx-max": 4096, "rx": 256, "tx": 256, "cqe-size": 64}});
    let result = call("map_values", json!(["rings", reply]))?;
    ensure!(
        result[0]
            == json!({"maximum_rx": 4096, "current_rx": 256, "current_tx": 256, "current_cqe_size": 64}),
        "only reported ring attributes may appear: {result}"
    );
    let missing = result[1].as_array().cloned().unwrap_or_default();
    for key in ["maximum_tx", "maximum_rx_mini", "current_rx_buf_len"] {
        ensure!(
            missing.contains(&json!(key)),
            "{key} must be unavailable: {result}"
        );
    }
    ensure!(
        !missing.contains(&json!("maximum_rx")),
        "reported key listed as unavailable"
    );
    Ok(())
}

#[test]
fn coalesce_keeps_the_established_names() -> Result<()> {
    let reply = json!({"coalesce": {
        "rx-usecs": 50, "rx-max-frames": 64, "tx-max-frames-irq": 3, "rate-sample-interval": 5,
        "use-adaptive-rx": 1
    }});
    let result = call("map_values", json!(["coalesce", reply]))?;
    ensure!(
        result[0]
            == json!({"rx_usecs": 50, "rx_frames": 64, "tx_frames_irq": 3, "sample_interval": 5}),
        "coalesce attribute mapping: {result}"
    );
    Ok(())
}

#[test]
fn link_fields_are_typed() -> Result<()> {
    let replies = json!({
        "linkmodes": {"speed": 10000, "duplex": 1, "autoneg": 1},
        "linkinfo": {"port": 0},
        "linkstate": {"link": 0}
    });
    ensure!(
        call("map_values", json!(["link", replies]))?
            == json!([{
                "speed": 10000, "duplex": "full", "auto_negotiation": true,
                "port": "twisted-pair", "link_detected": false
            }, []]),
        "link settings must be numbers, booleans and names"
    );
    Ok(())
}

#[test]
fn unknown_speed_and_duplex_are_not_reported() -> Result<()> {
    let replies = json!({
        "linkmodes": {"speed": 4294967295u64, "duplex": 255, "autoneg": 0},
        "linkstate": {"link": 1}
    });
    let result = call("map_values", json!(["link", replies]))?;
    ensure!(
        result[0] == json!({"auto_negotiation": false, "link_detected": true}),
        "unknown speed/duplex must not be reported: {result}"
    );
    let missing = result[1].as_array().cloned().unwrap_or_default();
    for key in ["speed", "duplex", "port"] {
        ensure!(
            missing.contains(&json!(key)),
            "{key} must be unavailable: {result}"
        );
    }
    Ok(())
}

#[test]
fn zero_speed_from_out_of_tree_sfc_is_unavailable() -> Result<()> {
    // fixtures/host-02/sfc-eth02_sf1/linkmodes.json: link down, speed 0, duplex 255.
    let replies = json!({
        "linkmodes": {"autoneg": 1, "speed": 0, "duplex": 255, "rate-matching": 0},
        "linkstate": {"link": 0}
    });
    let result = call("map_values", json!(["link", replies]))?;
    ensure!(
        result[0] == json!({"auto_negotiation": true, "link_detected": false}),
        "speed 0 must not be reported: {result}"
    );
    ensure!(
        result[1]
            .as_array()
            .is_some_and(|missing| missing.contains(&json!("speed"))),
        "speed must be unavailable: {result}"
    );
    let result = call(
        "map_values",
        json!(["link", {"linkmodes": {"speed": 10000, "duplex": 1}}]),
    )?;
    ensure!(
        result[0]["speed"] == json!(10000),
        "real speed lost: {result}"
    );
    Ok(())
}

#[test]
fn a_driver_without_the_operation_reports_everything_unavailable() -> Result<()> {
    let result = call("map_values", json!(["channels", {}]))?;
    ensure!(
        result[0] == json!({}),
        "no values without a reply: {result}"
    );
    ensure!(
        result[1].as_array().map(Vec::len) == Some(8),
        "all eight channel fields must be unavailable: {result}"
    );
    Ok(())
}

#[test]
fn fallback_text_is_cut_at_whole_lines() -> Result<()> {
    let text = (0..40)
        .map(|n| format!("line {n:02} of raw ethtool output"))
        .collect::<Vec<_>>()
        .join("\n");
    let base = json!({"interface": "eth0", "structured": false});
    let fitted = call("fit_text", json!([base.clone(), text, 400]))?;
    let kept = fitted["text"].as_str().unwrap_or_default();
    ensure!(
        fitted["truncated"] == true && !kept.is_empty() && !kept.ends_with('\n'),
        "oversized text must be truncated: {fitted}"
    );
    let lines: Vec<_> = kept.lines().collect();
    ensure!(
        lines
            .iter()
            .enumerate()
            .all(|(n, l)| *l == format!("line {n:02} of raw ethtool output")),
        "only whole leading lines may survive: {fitted}"
    );
    ensure!(
        fitted["omitted_records"] == json!(40 - lines.len()),
        "omitted_records counts the cut lines: {fitted}"
    );
    let small = call("fit_text", json!([base, "a\nb", 400]))?;
    ensure!(
        small["text"] == "a\nb" && small["truncated"] == false && small["omitted_records"] == 0,
        "text that fits stays whole: {small}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_VM and pinned Runner runtime"]
async fn observe_nic_aspects() -> Result<()> {
    let guest = catalog::Guest::start().await?;
    let result: Result<()> = async {
        let binding = guest.binding("observe_nic", json!({})).await?;
        binding
            .reject(json!({"interface": "catalog0", "aspect": "fec"}))
            .await?;
        binding.reject(json!({"aspect": "link"})).await?;
        binding
            .reject(json!({"interface": "eth-none", "aspect": "link"}))
            .await?;

        for aspect in ["link", "rings", "channels", "coalesce"] {
            let envelope = binding
                .call(json!({"interface": "catalog0", "aspect": aspect}))
                .await?;
            let value = catalog::projection(&envelope)?;
            ensure!(
                value["interface"] == "catalog0" && value["aspect"] == aspect,
                "aspect {aspect} reported the wrong identity"
            );
            ensure!(
                value["structured"].is_boolean(),
                "aspect {aspect} did not publish structured"
            );
            if value["structured"] == true {
                let block = &value[aspect];
                ensure!(
                    block["supported"].is_boolean() && block.get("values").is_some(),
                    "aspect {aspect} did not publish supported/values"
                );
            } else {
                ensure!(
                    value["text"].is_string(),
                    "aspect {aspect} fell back without raw text"
                );
            }
            for other in ["channels", "coalesce", "link", "rings"] {
                ensure!(
                    other == aspect || value.get(other).is_none(),
                    "aspect {aspect} leaked the {other} block"
                );
            }
        }

        // Netlink reports the speed as a number of Mb/s.
        let envelope = binding
            .call(json!({"interface": "catalog0", "aspect": "link"}))
            .await?;
        let value = catalog::projection(&envelope)?;
        if value["structured"] == true
            && let Some(speed) = value["link"]["values"].get("speed")
        {
            ensure!(speed.is_u64(), "link speed must be a number of Mb/s");
        }
        Ok(())
    }
    .await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}
