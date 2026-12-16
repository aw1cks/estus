use crate::{catalog, payload};
use anyhow::{Result, ensure};
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_LAB_VM and pinned Runner runtime"]
async fn observe_nic_eee() -> Result<()> {
    let guest = catalog::Guest::start_lab().await?;
    let result: Result<()> = async {
        let prepared = guest.shell("/usr/bin/ethtool --set-eee model0 eee on tx-lpi on tx-timer 237").await?;
        ensure!(prepared.status.success(), "native EEE setup failed: {prepared:?}");
        let binding = guest.binding("observe_nic_eee", json!({})).await?;
        for input in [json!({"interface":"management0"}), json!({"interface":"model0","enabled":true}), json!({"interface":"model0","operator_policy":{}})] {
            binding.reject(input).await?;
        }
        let ordinary = guest.ordinary("/usr/bin/ethtool --json --show-eee model0").await?;
        ensure!(ordinary.status.success(), "EEE read must work without root: {ordinary:?}");
        let native: serde_json::Value = serde_json::from_slice(&ordinary.stdout)?;
        ensure!(native[0]["status"] == "inactive" && native[0]["tx-lpi"] == 237, "native configuration/active distinction: {native}");
        let reply = binding.call(json!({"interface":"model0"})).await?;
        let value = catalog::projection(&reply)?;
        ensure!(value == &json!({"interface":"model0","driver":"estus_nic_model","scope":"software_model","enabled":true,"active":false,"tx_lpi_enabled":true,"tx_lpi_timer_us":237,"supported_modes":["100baseT/Full","1000baseT/Full"],"advertised_modes":["100baseT/Full","1000baseT/Full"],"peer_modes":[]}), "actual EEE projection: {value}");
        let changed = guest.shell("/usr/bin/ethtool --set-eee model0 eee off tx-lpi off tx-timer 913").await?;
        ensure!(changed.status.success(), "native LPI-off setup failed: {changed:?}");
        let reply = binding.call(json!({"interface":"model0"})).await?;
        let value = catalog::projection(&reply)?;
        ensure!(value["enabled"] == false && value["active"] == false && value["tx_lpi_enabled"] == false && value.get("tx_lpi_timer_us").is_none(), "hidden timer must remain unknown: {value}");
        let denied = guest.ordinary("printf 1 > /sys/module/estus_nic_model/parameters/eee_read_fault").await?;
        ensure!(!denied.status.success(), "fault control unexpectedly writable by ordinary account");
        for fault in [1, 2] {
            let control = guest.shell(&format!("printf {fault} > /sys/module/estus_nic_model/parameters/eee_read_fault")).await?;
            ensure!(control.status.success(), "root fault setup failed: {control:?}");
            let failed = binding.call(json!({"interface":"model0"})).await;
            if let Ok(envelope) = failed {
                ensure!(catalog::projection(&envelope).is_err(), "read failure became disabled success: {envelope}");
            }
            let reset = guest.shell("printf 0 > /sys/module/estus_nic_model/parameters/eee_read_fault").await?;
            ensure!(reset.status.success(), "fault reset failed");
        }
        let delay = guest.shell("printf 7000 > /sys/module/estus_nic_model/parameters/delay_ms").await?;
        ensure!(delay.status.success(), "bounded callback delay setup failed");
        let timed_out = binding.call(json!({"interface":"model0"})).await;
        let reset = guest.shell("printf 0 > /sys/module/estus_nic_model/parameters/delay_ms").await?;
        ensure!(reset.status.success(), "callback delay reset failed");
        if let Ok(envelope) = timed_out {
            ensure!(catalog::projection(&envelope).is_err(), "expired read returned cached or placeholder state: {envelope}");
        }
        let recovered = binding.call(json!({"interface":"model0"})).await?;
        let state = catalog::projection(&recovered)?;
        ensure!(state["enabled"] == false && state.get("tx_lpi_timer_us").is_none(), "post-timeout state or hidden timer changed: {state}");
        let alive = guest.ordinary("/usr/bin/id -u; cat /sys/class/net/management0/operstate").await?;
        ensure!(alive.status.success() && alive.stdout == b"1000\nup\n", "ordinary management path did not survive: {alive:?}");
        Ok(())
    }.await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}

#[test]
fn eee_text_parser_handles_every_captured_driver() -> Result<()> {
    let wrapped = "\tSupported EEE link modes:  100baseT/Full\n\t                           1000baseT/Full\n\tAdvertised EEE link modes:  100baseT/Full\n\t                            1000baseT/Full\n\tLink partner advertised EEE link modes:  Not reported\n";
    let cases = [
        // host-06 ens10f0 (igb, ethtool 6.11): enabled - inactive, Tx LPI 0, wrapped modes.
        ("ens10f0", format!("EEE settings for ens10f0:\n\tEEE status: enabled - inactive\n\tTx LPI: 0 (us)\n{wrapped}"),
         json!({"enabled":true,"active":false,"tx_lpi_enabled":true,"tx_lpi_timer_us":0,"supported_modes":["100baseT/Full","1000baseT/Full"],"advertised_modes":["100baseT/Full","1000baseT/Full"],"peer_modes":[]})),
        // host-05 ens15f0 (tg3, ethtool 6.2).
        ("ens15f0", format!("EEE settings for ens15f0:\n\tEEE status: enabled - inactive\n\tTx LPI: 2047 (us)\n{wrapped}"),
         json!({"enabled":true,"active":false,"tx_lpi_enabled":true,"tx_lpi_timer_us":2047,"supported_modes":["100baseT/Full","1000baseT/Full"],"advertised_modes":["100baseT/Full","1000baseT/Full"],"peer_modes":[]})),
        // host-04 ens10f0np0 (bnxt_en).
        ("ens10f0np0", "EEE settings for ens10f0np0:\n\tEEE status: enabled - inactive\n\tTx LPI: 8 (us)\n\tSupported EEE link modes:  10000baseT/Full\n\tAdvertised EEE link modes:  10000baseT/Full\n\tLink partner advertised EEE link modes:  Not reported\n".to_owned(),
         json!({"enabled":true,"active":false,"tx_lpi_enabled":true,"tx_lpi_timer_us":8,"supported_modes":["10000baseT/Full"],"advertised_modes":["10000baseT/Full"],"peer_modes":[]})),
        // host-03 eno1 (i40e): Tx LPI disabled and no modes reported at all.
        ("eno1", "EEE settings for eno1:\n\tEEE status: enabled - inactive\n\tTx LPI: disabled\n\tSupported EEE link modes:  Not reported\n\tAdvertised EEE link modes:  Not reported\n\tLink partner advertised EEE link modes:  Not reported\n".to_owned(),
         json!({"enabled":true,"active":false,"tx_lpi_enabled":false,"supported_modes":[],"advertised_modes":[],"peer_modes":[]})),
        // host-06 part-c after `--set-eee eee off`: no timer, no advertised modes.
        ("ens10f0", "EEE settings for ens10f0:\n\tEEE status: disabled\n\tTx LPI: disabled\n\tSupported EEE link modes:  100baseT/Full\n\t                           1000baseT/Full\n\tAdvertised EEE link modes:  Not reported\n\tLink partner advertised EEE link modes:  Not reported\n".to_owned(),
         json!({"enabled":false,"active":false,"tx_lpi_enabled":false,"supported_modes":["100baseT/Full","1000baseT/Full"],"advertised_modes":[],"peer_modes":[]})),
        ("x0", "EEE settings for x0:\n\tEEE status: enabled - active\n\tTx LPI: 10 (us)\n\tSupported EEE link modes:  1000baseT/Full\n\tAdvertised EEE link modes:  1000baseT/Full\n\tLink partner advertised EEE link modes:  1000baseT/Full\n".to_owned(),
         json!({"enabled":true,"active":true,"tx_lpi_enabled":true,"tx_lpi_timer_us":10,"supported_modes":["1000baseT/Full"],"advertised_modes":["1000baseT/Full"],"peer_modes":["1000baseT/Full"]})),
    ];
    for tool in ["observe_nic_eee", "change_nic_eee"] {
        for (interface, text, expected) in &cases {
            assert_eq!(
                payload::call(tool, "parse_eee", json!([text, interface]))?,
                json!({"ok":expected}),
                "{tool} {interface}: {text:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn eee_unsupported_is_a_capability_answer_and_bad_text_is_refused() -> Result<()> {
    let good = "EEE settings for eth0:\n\tEEE status: enabled - inactive\n\tTx LPI: 8 (us)\n\tSupported EEE link modes:  100baseT/Full\n\tAdvertised EEE link modes:  100baseT/Full\n\tLink partner advertised EEE link modes:  Not reported\n";
    let mut invalid = vec![
        String::new(),
        good.replace("eth0", "eth1"),
        good.replace("enabled - inactive", "enabled"),
        good.replace("enabled - inactive", "maybe"),
        good.replace("8 (us)", "8"),
        good.replace("8 (us)", "4294967296 (us)"),
        good.replace("\tTx LPI: 8 (us)\n", ""),
        good.replace("\tTx LPI: 8 (us)\n", "\tTx LPI: 8 (us)\n\tTx LPI: 8 (us)\n"),
        good.replace(
            "Advertised EEE link modes:  100baseT/Full",
            "Advertised EEE link modes:  1000baseT/Full",
        ),
        good.replace("Not reported", "100baseT/Full 100baseT/Full"),
        format!("{good}\tFuture: 1\n"),
        format!("{good}{}", " ".repeat(65536)),
    ];
    let many = (0..17)
        .map(|i| format!("m{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    invalid.push(good.replace(
        "100baseT/Full\n\tAdvertised",
        &format!("{many}\n\tAdvertised"),
    ));
    for tool in ["observe_nic_eee", "change_nic_eee"] {
        for text in &invalid {
            assert_eq!(
                payload::call(tool, "parse_eee", json!([text, "eth0"]))?,
                json!({"error":"ValueError"}),
                "{tool} input: {text:?}"
            );
        }
        let not_supported = good.replace("enabled - inactive", "not supported");
        assert_eq!(
            payload::call(tool, "parse_eee", json!([not_supported, "eth0"]))?,
            json!({"error":"Unsupported"}),
            "{tool}"
        );
        // host-01 ice/mlx5_core with ethtool 6.15 and USB gadgets: rc=1, Operation not supported.
        let unsupported = json!({"returncode":1,"timed_out":false,"stdout":"","stderr":"netlink error: Operation not supported\n"});
        assert_eq!(
            payload::call(tool, "eee_output", json!([unsupported]))?,
            json!({"error":"Unsupported"}),
            "{tool}"
        );
        // ethtool 6.2 rejects --json: a real failure, not a capability answer.
        let bad_arg = json!({"returncode":1,"timed_out":false,"stdout":"","stderr":"ethtool: bad command line argument(s)\n"});
        assert_eq!(
            payload::call(tool, "eee_output", json!([bad_arg]))?,
            json!({"error":"CommandFailed"}),
            "{tool}"
        );
        assert_eq!(
            payload::call(tool, "usb_bus", json!(["usb"]))?,
            json!({"ok":true}),
            "{tool}"
        );
    }
    Ok(())
}
