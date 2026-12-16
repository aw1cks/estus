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
        ensure!(value == &json!({"interface":"model0","driver":"estus_nic_model","scope":"software_model","structured":true,"source":"ethtool netlink eee-get; driver-reported, not physical link proof","enabled":true,"active":false,"tx_lpi_enabled":true,"tx_lpi_timer_us":237,"supported_modes":["100baseT/Full","1000baseT/Full"],"advertised_modes":["100baseT/Full","1000baseT/Full"],"peer_modes":[]}), "actual EEE projection: {value}");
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
fn eee_state_maps_netlink_reply_and_supported_mask() -> Result<()> {
    let both = json!(["100baseT/Full", "1000baseT/Full"]);
    for (reply, supported, expected) in [
        (
            json!({"modes-ours":both,"modes-peer":[],"active":0,"enabled":1,"tx-lpi-enabled":1,"tx-lpi-timer":237}),
            both.clone(),
            json!({"enabled":true,"active":false,"tx_lpi_enabled":true,"tx_lpi_timer_us":237,"supported_modes":both,"advertised_modes":both,"peer_modes":[]}),
        ),
        // TX LPI off: the timer stays unreported even though the kernel carries one.
        (
            json!({"modes-ours":[],"modes-peer":[],"active":0,"enabled":0,"tx-lpi-enabled":0,"tx-lpi-timer":913}),
            both.clone(),
            json!({"enabled":false,"active":false,"tx_lpi_enabled":false,"supported_modes":both,"advertised_modes":[],"peer_modes":[]}),
        ),
        (
            json!({"modes-ours":["1000baseT/Full"],"modes-peer":["1000baseT/Full"],"active":1,"enabled":1,"tx-lpi-enabled":1,"tx-lpi-timer":0}),
            json!(["1000baseT/Full"]),
            json!({"enabled":true,"active":true,"tx_lpi_enabled":true,"tx_lpi_timer_us":0,"supported_modes":["1000baseT/Full"],"advertised_modes":["1000baseT/Full"],"peer_modes":["1000baseT/Full"]}),
        ),
        // A driver reporting no EEE modes at all (i40e).
        (
            json!({"active":0,"enabled":1,"tx-lpi-enabled":0}),
            json!([]),
            json!({"enabled":true,"active":false,"tx_lpi_enabled":false,"supported_modes":[],"advertised_modes":[],"peer_modes":[]}),
        ),
    ] {
        assert_eq!(
            payload::call("observe_nic_eee", "eee_state", json!([reply, supported]))?,
            json!({"ok":expected}),
            "input: {reply}"
        );
    }
    Ok(())
}

#[test]
fn eee_state_refuses_invalid_replies() -> Result<()> {
    let good = json!({"modes-ours":["100baseT/Full"],"modes-peer":[],"active":0,"enabled":1,"tx-lpi-enabled":1,"tx-lpi-timer":8});
    let supported = json!(["100baseT/Full"]);
    let with = |key: &str, value: serde_json::Value| {
        let mut reply = good.clone();
        reply[key] = value;
        reply
    };
    let many: Vec<String> = (0..17).map(|i| format!("m{i}")).collect();
    for (reply, supported) in [
        (with("enabled", json!(2)), supported.clone()),
        (with("active", json!(true)), supported.clone()),
        (
            with("tx-lpi-timer", json!(4294967296u64)),
            supported.clone(),
        ),
        (with("tx-lpi-timer", json!(-1)), supported.clone()),
        (
            with("modes-ours", json!(["1000baseT/Full"])),
            supported.clone(),
        ),
        (with("modes-peer", json!(["bad name"])), supported.clone()),
        (
            with("modes-peer", json!(["100baseT/Full", "100baseT/Full"])),
            supported.clone(),
        ),
        (good.clone(), json!(many)),
        (json!([]), supported.clone()),
        (
            json!({"enabled":1,"active":0,"tx-lpi-enabled":1}),
            supported.clone(),
        ),
    ] {
        assert_eq!(
            payload::call("observe_nic_eee", "eee_state", json!([reply, supported]))?,
            json!({"error":"ValueError"}),
            "input: {reply}"
        );
    }
    Ok(())
}

#[test]
fn eee_usb_gadgets_are_not_physical_nics() -> Result<()> {
    assert_eq!(
        payload::call("observe_nic_eee", "usb_bus", json!(["usb"]))?,
        json!({"ok":true})
    );
    assert_eq!(
        payload::call("observe_nic_eee", "usb_bus", json!(["pci"]))?,
        json!({"ok":false})
    );
    Ok(())
}
