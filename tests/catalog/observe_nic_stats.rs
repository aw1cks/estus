use crate::{catalog, payload};
use anyhow::{Result, ensure};
use serde_json::json;

fn call(function: &str, args: serde_json::Value) -> Result<serde_json::Value> {
    payload::call("observe_nic_stats", function, args)?
        .get("ok")
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("{function} raised"))
}

#[test]
fn counters_are_filtered_case_insensitively() -> Result<()> {
    let stats = json!({"rx_packets": 5, "TX_Packets": 7, "rx_errors": 0});
    ensure!(
        call("select_counters", json!([stats.clone(), "PACKETS"]))?
            == json!([[{"name": "TX_Packets", "value": 7}, {"name": "rx_packets", "value": 5}], 0]),
        "filter must match a name substring regardless of case"
    );
    ensure!(
        call("select_counters", json!([stats, ""]))?[0]
            .as_array()
            .map(Vec::len)
            == Some(3),
        "an empty filter keeps every counter"
    );
    Ok(())
}

#[test]
fn counters_that_cannot_be_reported_are_counted_not_clamped() -> Result<()> {
    let stats = json!({
        "ok": 1,
        "huge": 9007199254740992u64,
        "bell\u{7}": 3,
        "": 4
    });
    let result = call("select_counters", json!([stats, ""]))?;
    ensure!(
        result == json!([[{"name": "ok", "value": 1}], 3]),
        "values over 2^53-1 and unprintable names are skipped and counted: {result}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_VM and pinned Runner runtime"]
async fn observe_nic_stats() -> Result<()> {
    let guest = catalog::Guest::start().await?;
    let result: Result<()> = async {
        let binding = guest.binding("observe_nic_stats", json!({})).await?;
        binding.reject(json!({"unexpected":true})).await?;
        binding.reject(json!({"interface":"bad;selector"})).await?;
        let envelope = binding.call(json!({"interface":"eth0"})).await?;
        let value = catalog::projection(&envelope)?;
        ensure!(
            value["structured"] == true,
            "driver statistics come from the ioctl, never text"
        );
        let observed = guest.shell("ethtool -S eth0").await?;
        ensure!(observed.status.success(), "statistics oracle failed");
        let text = String::from_utf8(observed.stdout)?;
        let counters = value["counters"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("missing counters"))?;
        ensure!(!counters.is_empty(), "positive driver counters required");
        for c in counters {
            let name = c["name"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("counter name"))?;
            let actual = text
                .lines()
                .find_map(|line| {
                    let (key, value) = line.trim().split_once(':')?;
                    (key == name)
                        .then(|| value.trim().parse::<u64>().ok())
                        .flatten()
                })
                .ok_or_else(|| anyhow::anyhow!("counter not independently observed"))?;
            let projected = c["value"]
                .as_u64()
                .ok_or_else(|| anyhow::anyhow!("counter value missing"))?;
            ensure!(
                projected <= actual,
                "cumulative driver counter exceeds later independent observation"
            );
        }
        Ok(())
    }
    .await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}
