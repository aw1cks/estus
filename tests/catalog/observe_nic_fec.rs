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

#[test]
fn fec_parser_preserves_reported_encodings_and_order() -> Result<()> {
    for (text, configured, active) in [
        (
            "FEC parameters for fec0:\nSupported/Configured FEC encodings: None\nActive FEC encoding: None\n",
            json!(["none"]),
            "none",
        ),
        (
            "FEC parameters for fec0:\nSupported/Configured FEC encodings: Off\nActive FEC encoding: Off\n",
            json!(["off"]),
            "off",
        ),
        (
            "FEC parameters for fec0:\nSupported/Configured FEC encodings: RS BaseR LLRS\nActive FEC encoding: BaseR\n",
            json!(["rs", "baser", "llrs"]),
            "baser",
        ),
        (
            "Supported/Configured FEC encodings: Auto\nActive FEC encoding: RS\n",
            json!(["auto"]),
            "rs",
        ),
    ] {
        assert_eq!(
            payload::call("observe_nic_fec", "parse_fec", json!([text]))?,
            json!({"ok":{"configured":configured,"active":active}}),
            "input: {text:?}"
        );
    }
    Ok(())
}

#[test]
fn fec_parser_refuses_missing_unknown_duplicate_and_ambiguous_state() -> Result<()> {
    for text in [
        "FEC parameters for fec0:\n".to_owned(),
        "Supported/Configured FEC encodings: RS\n".to_owned(),
        "Active FEC encoding: RS\n".to_owned(),
        "Supported/Configured FEC encodings:\nActive FEC encoding: RS\n".to_owned(),
        "Supported/Configured FEC encodings: RS\nActive FEC encoding:\n".to_owned(),
        "Supported/Configured FEC encodings: Future\nActive FEC encoding: RS\n".to_owned(),
        "Supported/Configured FEC encodings: RS\nActive FEC encoding: Future\n".to_owned(),
        "Supported/Configured FEC encodings: RS RS\nActive FEC encoding: RS\n".to_owned(),
        "Supported/Configured FEC encodings: RS\nActive FEC encoding: RS BaseR\n".to_owned(),
        "Supported/Configured FEC encodings: RS\nSupported/Configured FEC encodings: Off\nActive FEC encoding: RS\n".to_owned(),
        "Supported/Configured FEC encodings: RS\nActive FEC encoding: RS\nActive FEC encoding: RS\n".to_owned(),
        format!(
            "Supported/Configured FEC encodings: RS\nActive FEC encoding: RS\n{}",
            " ".repeat(65536)
        ),
    ] {
        assert_eq!(
            payload::call("observe_nic_fec", "parse_fec", json!([text]))?,
            json!({"error":"ValueError"}),
            "input: {text:?}"
        );
    }
    Ok(())
}

#[test]
fn fec_parser_accepts_every_real_capture_shape() -> Result<()> {
    // host-01 ens2f0np0 (mlx5_core), host-02 enp33s0f2 (ice, link down, multi-value),
    // host-03 eno1 (i40e, link down), host-02 enp65s0 (exanic), host-04 ens10f0np0 (bnxt_en).
    for tool in ["observe_nic_fec", "change_nic_fec"] {
        for (text, configured, active) in [
            (
                "FEC parameters for ens2f0np0:\nSupported/Configured FEC encodings: Auto\nActive FEC encoding: RS\n",
                json!(["auto"]),
                "rs",
            ),
            (
                "FEC parameters for enp33s0f2:\nSupported/Configured FEC encodings: Auto RS BaseR\nActive FEC encoding: Off\n",
                json!(["auto", "rs", "baser"]),
                "off",
            ),
            (
                "FEC parameters for eno1:\nSupported/Configured FEC encodings: Off\nActive FEC encoding: BaseR\n",
                json!(["off"]),
                "baser",
            ),
            (
                "FEC parameters for enp65s0:\nSupported/Configured FEC encodings: None\nActive FEC encoding: None\n",
                json!(["none"]),
                "none",
            ),
            (
                "FEC parameters for ens10f0np0:\nSupported/Configured FEC encodings: None\nActive FEC encoding: Off\n",
                json!(["none"]),
                "off",
            ),
            (
                "FEC parameters for ens2f1np1:\nSupported/Configured FEC encodings: RS\nActive FEC encoding: None\n",
                json!(["rs"]),
                "none",
            ),
        ] {
            assert_eq!(
                payload::call(tool, "parse_fec", json!([text]))?,
                json!({"ok":{"configured":configured,"active":active}}),
                "{tool}: {text:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn fec_unsupported_drivers_are_a_capability_answer_not_a_failure() -> Result<()> {
    // host-05 tg3, host-06 igb, host-08 in-tree sfc: rc=1, `netlink error: Operation not supported`.
    for tool in ["observe_nic_fec", "change_nic_fec"] {
        let unsupported = json!({"returncode":1,"timed_out":false,"stdout":"","stderr":"netlink error: Operation not supported\n"});
        assert_eq!(
            payload::call(tool, "fec_output", json!([unsupported]))?,
            json!({"error":"Unsupported"}),
            "{tool}"
        );
        let failed = json!({"returncode":1,"timed_out":false,"stdout":"","stderr":"netlink error: No such device\n"});
        assert_eq!(
            payload::call(tool, "fec_output", json!([failed]))?,
            json!({"error":"CommandFailed"}),
            "{tool}"
        );
        let timed_out = json!({"returncode":-9,"timed_out":true,"stdout":"","stderr":""});
        assert_eq!(
            payload::call(tool, "fec_output", json!([timed_out]))?,
            json!({"error":"TimeoutError"}),
            "{tool}"
        );
        let ok = json!({"returncode":0,"timed_out":false,"stdout":"FEC parameters for x:\n","stderr":""});
        assert_eq!(
            payload::call(tool, "fec_output", json!([ok]))?,
            json!({"ok":"FEC parameters for x:\n"}),
            "{tool}"
        );
        assert_eq!(
            payload::call(tool, "usb_bus", json!(["usb"]))?,
            json!({"ok":true}),
            "{tool}"
        );
        assert_eq!(
            payload::call(tool, "usb_bus", json!(["pci"]))?,
            json!({"ok":false}),
            "{tool}"
        );
    }
    Ok(())
}
