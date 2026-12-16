use crate::{catalog, payload};
use anyhow::{Result, ensure};
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_LAB_VM and pinned Runner runtime"]
async fn observe_nic_fec() -> Result<()> {
    let guest = catalog::Guest::start_lab().await?;
    let result: Result<()> = async {
        let prepared = guest
            .shell("/usr/bin/ethtool --set-fec fec0 encoding rs")
            .await?;
        ensure!(
            prepared.status.success(),
            "independent FEC preparation failed: {prepared:?}"
        );
        let binding = guest.binding("observe_nic_fec", json!({})).await?;
        binding.reject(json!({"interface":"management0"})).await?;
        binding
            .reject(json!({"interface":"fec0", "mode":"off"}))
            .await?;
        binding
            .reject(json!({"interface":"fec0", "operator_policy":{}}))
            .await?;
        let reply = binding.call(json!({"interface":"fec0"})).await?;
        let value = catalog::projection(&reply)?;
        ensure!(
            value["interface"] == "fec0"
                && value["driver"] == "netdevsim"
                && value["structured"] == true
                && value["configured"] == json!(["rs"])
                && value["active"] == "rs",
            "actual selected FEC state mismatch: {value}"
        );
        let oracle = guest.shell("/usr/bin/ethtool --show-fec fec0").await?;
        ensure!(
            oracle.status.success(),
            "independent FEC observation failed"
        );
        let text = String::from_utf8_lossy(&oracle.stdout);
        ensure!(
            text.lines()
                .any(|line| line.trim() == "Supported/Configured FEC encodings: RS")
                && text
                    .lines()
                    .any(|line| line.trim() == "Active FEC encoding: RS"),
            "independent RS readback missing: {text}"
        );
        let changed = guest
            .shell("/usr/bin/ethtool --set-fec fec0 encoding off")
            .await?;
        ensure!(changed.status.success(), "independent FEC change failed");
        let reply = binding.call(json!({"interface":"fec0"})).await?;
        let value = catalog::projection(&reply)?;
        ensure!(
            value["configured"] == json!(["off"]) && value["active"] == "off",
            "FEC readback was cached or lost exact off encoding: {value}"
        );
        Ok(())
    }
    .await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}

const LINK_MODES: [&str; 5] = ["10baseT/Half", "None", "RS", "BASER", "LLRS"];

#[test]
fn fec_state_maps_kernel_bits_to_tokens_in_a_fixed_order() -> Result<()> {
    for (reply, configured, active) in [
        // netdevsim after `set-fec encoding off`: the kernel's None bit is ETHTOOL_FEC_OFF.
        (
            json!({"modes":["None"],"auto":0,"active":1}),
            json!(["off"]),
            "off",
        ),
        (
            json!({"modes":["RS"],"auto":0,"active":2}),
            json!(["rs"]),
            "rs",
        ),
        (
            json!({"modes":["LLRS","BASER","RS"],"auto":0,"active":3}),
            json!(["rs", "baser", "llrs"]),
            "baser",
        ),
        (
            json!({"modes":[],"auto":1,"active":2}),
            json!(["auto"]),
            "rs",
        ),
        (
            json!({"modes":["RS","BASER"],"auto":1,"active":0}),
            json!(["auto", "rs", "baser"]),
            "none",
        ),
        // A driver without FEC control: no bit, no auto flag, no active attribute.
        (json!({"modes":[]}), json!(["none"]), "none"),
    ] {
        assert_eq!(
            payload::call("observe_nic_fec", "fec_state", json!([reply, LINK_MODES]))?,
            json!({"ok":{"configured":configured,"active":active}}),
            "input: {reply}"
        );
    }
    Ok(())
}

#[test]
fn fec_state_refuses_unknown_and_inconsistent_replies() -> Result<()> {
    let modes = [
        "10baseT/Half",
        "None",
        "RS",
        "BASER",
        "LLRS",
        "100baseT/Full",
    ];
    for reply in [
        json!({"modes":["Future"],"auto":0}),
        json!({"modes":["bit75"],"auto":0}),
        json!({"modes":["RS"],"active":6}),
        json!({"modes":["RS"],"active":5}),
        json!({"modes":["RS"],"active":-1}),
        json!({"modes":["RS"],"active":true}),
        json!({"modes":["RS"],"active":0.5}),
    ] {
        assert_eq!(
            payload::call("observe_nic_fec", "fec_state", json!([reply, modes]))?,
            json!({"error":"ValueError"}),
            "input: {reply}"
        );
    }
    assert_eq!(
        payload::call("observe_nic_fec", "fec_state", json!([1, modes]))?,
        json!({"error":"ValueError"})
    );
    Ok(())
}

#[test]
fn fec_usb_gadgets_are_not_physical_nics() -> Result<()> {
    assert_eq!(
        payload::call("observe_nic_fec", "usb_bus", json!(["usb"]))?,
        json!({"ok":true})
    );
    assert_eq!(
        payload::call("observe_nic_fec", "usb_bus", json!(["pci"]))?,
        json!({"ok":false})
    );
    Ok(())
}
