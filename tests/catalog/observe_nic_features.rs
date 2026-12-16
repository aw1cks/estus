use crate::{catalog, payload};
use anyhow::{Result, ensure};
use serde_json::json;
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_VM and pinned Runner runtime"]
async fn observe_nic_features() -> Result<()> {
    let guest = catalog::Guest::start().await?;
    let result: Result<()> = async {
        let binding = guest.binding("observe_nic_features", json!({})).await?;
        binding.reject(json!({"unexpected":true})).await?;
        binding.reject(json!({"interface":"bad;selector"})).await?;
        let envelope = binding.call(json!({"interface":"eth0"})).await?;
        let value = catalog::projection(&envelope)?;
        let observed = guest.shell("ethtool -k eth0").await?;
        ensure!(observed.status.success(), "offload oracle failed");
        let text = String::from_utf8(observed.stdout)?;
        let rx = text
            .lines()
            .find_map(|l| l.strip_prefix("rx-checksumming: "))
            .ok_or_else(|| anyhow::anyhow!("missing checksum observation"))?;
        ensure!(value["structured"] == true, "netlink path expected");
        ensure!(
            value["features"]["rx_checksumming"] == rx.trim(),
            "offload state differs"
        );
        Ok(())
    }
    .await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}

const KNOWN: [&str; 6] = [
    "rx-checksum",
    "tx-checksum-ip-generic",
    "tx-checksum-ipv4",
    "tx-scatter-gather",
    "rx-gro",
    "rx-lro",
];

#[test]
fn feature_values_follow_the_ethtool_annotations() -> Result<()> {
    // hw, wanted, active, nochange
    let result = payload::call(
        "observe_nic_features",
        "feature_values",
        json!([
            KNOWN,
            [
                "rx-checksum",
                "tx-checksum-ip-generic",
                "tx-scatter-gather",
                "rx-gro"
            ],
            ["rx-checksum", "tx-checksum-ip-generic", "rx-gro", "rx-lro"],
            ["rx-checksum", "tx-checksum-ip-generic", "tx-scatter-gather"],
            ["rx-lro"],
        ]),
    )?;
    assert_eq!(
        result,
        json!({"ok":[
            {
                "rx_checksumming":"on",
                // ipv4 is fixed but generic is changeable: the group is not fixed.
                "tx_checksumming":"on",
                // active on, wanted off
                "scatter_gather":"on [requested off]",
                // active off, wanted on
                "generic_receive_offload":"off [requested on]",
                // not in hw: fixed, whatever was wanted
                "large_receive_offload":"off [fixed] [requested on]"
            },
            ["tcp_segmentation_offload","generic_segmentation_offload","rx_vlan_offload","tx_vlan_offload","receive_hashing"]
        ]})
    );
    Ok(())
}

#[test]
fn feature_values_mark_features_the_device_cannot_change_as_fixed() -> Result<()> {
    let result = payload::call(
        "observe_nic_features",
        "feature_values",
        json!([["rx-lro", "tx-checksum-ipv4"], [], [], [], ["rx-lro"]]),
    )?;
    assert_eq!(result["ok"][0]["large_receive_offload"], "off [fixed]");
    assert_eq!(result["ok"][0]["tx_checksumming"], "off [fixed]");
    Ok(())
}

#[test]
fn feature_text_is_cut_at_whole_lines() -> Result<()> {
    let line = format!("{}\n", "x".repeat(999));
    let text = line.repeat(20);
    assert_eq!(
        payload::call("observe_nic_features", "truncate_text", json!([text]))?,
        json!({"ok":[line.repeat(16), 4]})
    );
    assert_eq!(
        payload::call("observe_nic_features", "truncate_text", json!(["rx: on\n"]))?,
        json!({"ok":["rx: on\n", 0]})
    );
    Ok(())
}
