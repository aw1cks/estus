use crate::{catalog, payload};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

async fn native(guest: &catalog::Guest, enabled: bool, timer: u64) -> Result<()> {
    let output = guest
        .shell("/usr/bin/ethtool --json --show-eee model0")
        .await?;
    ensure!(
        output.status.success(),
        "native EEE read failed: {output:?}"
    );
    let value: Value = serde_json::from_slice(&output.stdout)?;
    ensure!(
        value[0]["ifname"] == "model0"
            && value[0]["status"] == if enabled { "inactive" } else { "disabled" }
            && value[0]["tx-lpi"] == timer,
        "native EEE readback mismatch: {value}"
    );
    Ok(())
}

async fn writes(guest: &catalog::Guest) -> Result<u64> {
    let output = guest
        .shell("cat /sys/module/estus_nic_model/parameters/eee_writes")
        .await?;
    ensure!(
        output.status.success(),
        "native write counter unavailable: {output:?}"
    );
    String::from_utf8(output.stdout)?
        .trim()
        .parse()
        .context("EEE callback counter")
}

async fn fault(guest: &catalog::Guest, value: u8) -> Result<()> {
    let output = guest
        .shell(&format!(
            "printf {value} > /sys/module/estus_nic_model/parameters/eee_write_fault"
        ))
        .await?;
    ensure!(
        output.status.success(),
        "root-only EEE fault setup failed: {output:?}"
    );
    Ok(())
}

fn completed_failure(envelope: &Value) -> Result<()> {
    ensure!(
        envelope["error"]["code"] == "payload_failed"
            && envelope["error"]["remote_state_unknown"] == false
            && envelope["data"]["status"] == "failed"
            && envelope["data"]["complete"] == true
            && envelope["data"]["runner_rc"]
                .as_i64()
                .is_some_and(|code| code != 0)
            && envelope["data"]["changed"].is_null()
            && envelope["data"]["projection"]["status"] == "unavailable",
        "failed NIC operation lost evidence or claimed unchanged/success: {envelope}"
    );
    Ok(())
}

fn state(enabled: bool, timer: Option<u64>) -> Value {
    let mut value = json!({"enabled":enabled,"active":false,"tx_lpi_enabled":timer.is_some(),"supported_modes":["100baseT/Full","1000baseT/Full"],"advertised_modes":["100baseT/Full","1000baseT/Full"],"peer_modes":[]});
    if let Some(timer) = timer {
        value["tx_lpi_timer_us"] = json!(timer);
    }
    value
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_LAB_VM"]
async fn change_nic_eee() -> Result<()> {
    let guest = catalog::Guest::start_lab().await?;
    let result: Result<()> = async {
        let prepared = guest.shell("/usr/bin/ethtool --set-eee model0 eee off tx-lpi off tx-timer 913").await?;
        ensure!(prepared.status.success(), "native LPI-off setup failed: {prepared:?}");
        let binding = guest.binding("change_nic_eee", json!({})).await?;
        for input in [
            json!({"interface":"management0","enabled":true,"tx_lpi_timer_us":237}),
            json!({"interface":"model0","enabled":true,"tx_lpi_timer_us":-1}),
            json!({"interface":"model0","enabled":true,"tx_lpi_timer_us":1000001}),
            json!({"interface":"model0","enabled":true,"tx_lpi_timer_us":true}),
            json!({"interface":"model0","enabled":"on","tx_lpi_timer_us":237}),
            json!({"interface":"model0","enabled":true,"tx_lpi_timer_us":237,"operator_policy":{"allow_runtime_tuning":true}}),
            json!({"interface":"model0","enabled":true,"tx_lpi_timer_us":237,"tx_lpi_enabled":false}),
        ] {
            binding.reject(input).await?;
        }
        let denied = guest.ordinary("/usr/bin/ethtool --set-eee model0 eee on tx-lpi on tx-timer 237").await?;
        ensure!(!denied.status.success(), "ordinary kernel setter unexpectedly allowed");
        let denied = guest.ordinary("printf 1 > /sys/module/estus_nic_model/parameters/eee_write_fault").await?;
        ensure!(!denied.status.success(), "ordinary account changed root-only fault control");
        let count = writes(&guest).await?;
        let request = json!({"interface":"model0","enabled":true,"tx_lpi_timer_us":237});
        let reply = binding.call(request.clone()).await?;
        let value = catalog::projection(&reply)?;
        ensure!(value == &json!({"interface":"model0","driver":"estus_nic_model","scope":"software_model","structured":true,"before":state(false,None),"after":state(true,Some(237)),"changed":true,"verified":true,"persistence":"runtime_only"}), "complete EEE mutation/readback: {value}");
        ensure!(reply["data"]["changed"] == true, "EEE change evidence lost");
        native(&guest, true, 237).await?;
        ensure!(writes(&guest).await? == count + 1, "enable must invoke one kernel setter");
        let reply = binding.call(request).await?;
        let value = catalog::projection(&reply)?;
        ensure!(value["changed"] == false && value["before"] == state(true,Some(237)) && value["after"] == state(true,Some(237)) && value["verified"] == true, "no-op must report actual unchanged state: {value}");
        ensure!(reply["data"]["changed"] == false, "EEE no-op reported a change");
        ensure!(writes(&guest).await? == count + 1, "no-op invoked kernel setter");
        let reply = binding.call(json!({"interface":"model0","enabled":false,"tx_lpi_timer_us":0})).await?;
        let value = catalog::projection(&reply)?;
        ensure!(value["changed"] == true && value["before"] == state(true,Some(237)) && value["after"] == state(false,Some(0)), "explicit disable keeps fixed LPI on and explicit zero timer: {value}");
        native(&guest, false, 0).await?;
        let reply = binding.call(json!({"interface":"model0","enabled":true,"tx_lpi_timer_us":1000000})).await?;
        let value = catalog::projection(&reply)?;
        ensure!(value["changed"] == true && value["after"] == state(true,Some(1000000)), "explicit reverse: {value}");
        native(&guest, true, 1000000).await?;
        let alive = guest.ordinary("/usr/bin/id -u; cat /sys/class/net/management0/operstate").await?;
        ensure!(alive.status.success() && alive.stdout == b"1000\nup\n", "ordinary management path lost: {alive:?}");
        Ok(())
    }.await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_LAB_VM"]
async fn nic_eee_set_failures_preserve_partial_effects_without_replay() -> Result<()> {
    let guest = catalog::Guest::start_lab().await?;
    let result: Result<()> = async {
        let binding = guest.binding("change_nic_eee", json!({})).await?;
        for injected in [1, 2] {
            let before = writes(&guest).await?;
            let control = guest
                .shell(&format!(
                    "printf {injected} > /sys/module/estus_nic_model/parameters/eee_read_fault"
                ))
                .await?;
            ensure!(control.status.success(), "root read-fault setup failed");
            let failed = binding
                .call(json!({"interface":"model0","enabled":true,"tx_lpi_timer_us":237}))
                .await?;
            completed_failure(&failed)?;
            ensure!(
                writes(&guest).await? == before,
                "unsupported/read-error observation reached a setter"
            );
            let reset = guest
                .shell("printf 0 > /sys/module/estus_nic_model/parameters/eee_read_fault")
                .await?;
            ensure!(reset.status.success(), "root read-fault reset failed");
        }
        for injected in [1, 2, 3] {
            fault(&guest, 0).await?;
            let baseline = guest
                .shell("/usr/bin/ethtool --set-eee model0 eee off tx-lpi on tx-timer 100")
                .await?;
            ensure!(
                baseline.status.success(),
                "native fault baseline failed: {baseline:?}"
            );
            let before = writes(&guest).await?;
            fault(&guest, injected).await?;
            let failed = binding
                .call(json!({"interface":"model0","enabled":true,"tx_lpi_timer_us":237}))
                .await?;
            completed_failure(&failed)?;
            ensure!(
                writes(&guest).await? == before + 1,
                "fault {injected} was skipped, replayed or rolled back"
            );
            // Fault 3 applies state then returns EIO; do not pretend that failure means unchanged.
            if injected == 3 {
                native(&guest, true, 237).await?;
            } else {
                native(&guest, false, 100).await?;
            }
            fault(&guest, 0).await?;
        }
        let alive = guest
            .ordinary("/usr/bin/id -u; cat /sys/class/net/management0/operstate")
            .await?;
        ensure!(
            alive.status.success() && alive.stdout == b"1000\nup\n",
            "management path lost after partial effects: {alive:?}"
        );
        Ok(())
    }
    .await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}

#[test]
fn eee_state_maps_decoded_netlink_replies() -> Result<()> {
    // Bitset replies decode to plain lists in the bridge: no `mask`, so the
    // supported modes equal the advertised ones.
    let reply = json!({"enabled": 1, "active": 0, "tx-lpi-enabled": 1, "tx-lpi-timer": 237,
        "modes-ours": ["100baseT/Full"], "modes-peer": []});
    let actual = payload::call("change_nic_eee", "eee_state", json!([reply]))?;
    ensure!(
        actual
            == json!({"ok": {"enabled": true, "active": false, "tx_lpi_enabled": true,
            "tx_lpi_timer_us": 237, "supported_modes": ["100baseT/Full"],
            "advertised_modes": ["100baseT/Full"], "peer_modes": []}}),
        "EEE mapping changed: {actual}"
    );
    // Without Tx LPI no timer is reported, never zero.
    let reply = json!({"enabled": 0, "active": 0, "tx-lpi-enabled": 0, "tx-lpi-timer": 17});
    let actual = payload::call("change_nic_eee", "eee_state", json!([reply]))?;
    ensure!(
        actual
            == json!({"ok": {"enabled": false, "active": false, "tx_lpi_enabled": false,
            "supported_modes": [], "advertised_modes": [], "peer_modes": []}}),
        "disabled EEE reported a timer: {actual}"
    );
    for reply in [
        json!({"active": 0}),
        json!({"enabled": 2}),
        json!({"enabled": 1, "tx-lpi-enabled": 1, "tx-lpi-timer": -1}),
        json!({"enabled": 1, "modes-ours": ["bad mode"]}),
    ] {
        let actual = payload::call("change_nic_eee", "eee_state", json!([reply]))?;
        ensure!(
            actual == json!({"error": "ValueError"}),
            "unsafe EEE reply accepted ({reply}): {actual}"
        );
    }
    Ok(())
}

#[test]
fn eee_request_sends_only_what_the_call_changes() -> Result<()> {
    let on =
        json!({"enabled": true, "active": false, "tx_lpi_enabled": true, "tx_lpi_timer_us": 0});
    // igb after a disable: Tx LPI reported off, kernel timer still 0.
    let off = json!({"enabled": false, "active": false, "tx_lpi_enabled": false});
    for (enabled, timer, state, current, expected) in [
        (false, 0, &on, json!(0), json!({"enabled": 0})),
        (false, 100, &on, json!(0), json!({"enabled": 0})),
        (true, 0, &off, json!(0), json!({"enabled": 1})),
        (true, 0, &on, json!(0), json!({"enabled": 1})),
        (
            true,
            100,
            &on,
            json!(0),
            json!({"enabled": 1, "tx-lpi-enabled": 1, "tx-lpi-timer": 100}),
        ),
        (
            true,
            0,
            &off,
            json!(null),
            json!({"enabled": 1, "tx-lpi-enabled": 1, "tx-lpi-timer": 0}),
        ),
    ] {
        let actual = payload::call(
            "change_nic_eee",
            "eee_request",
            json!([enabled, timer, state, current]),
        )?;
        ensure!(
            actual == json!({"ok": expected}),
            "EEE request for {enabled} {timer} {state} {current}: {actual}"
        );
    }
    // Enabled with Tx LPI off needs the attributes even at the current timer.
    let lpi_off = json!({"enabled": true, "active": false, "tx_lpi_enabled": false});
    let actual = payload::call(
        "change_nic_eee",
        "eee_request",
        json!([true, 0, lpi_off, 0]),
    )?;
    ensure!(
        actual == json!({"ok": {"enabled": 1, "tx-lpi-enabled": 1, "tx-lpi-timer": 0}}),
        "Tx LPI left off: {actual}"
    );
    Ok(())
}

#[test]
fn eee_matches_verifies_exactly_what_was_requested() -> Result<()> {
    let off =
        json!({"enabled": false, "active": false, "tx_lpi_enabled": true, "tx_lpi_timer_us": 5});
    let on =
        json!({"enabled": true, "active": false, "tx_lpi_enabled": true, "tx_lpi_timer_us": 237});
    let on_no_lpi = json!({"enabled": true, "active": false, "tx_lpi_enabled": false});
    let disable = json!({"enabled": 0});
    let enable = json!({"enabled": 1});
    let enable_timer = json!({"enabled": 1, "tx-lpi-enabled": 1, "tx-lpi-timer": 237});
    for (state, request, expected) in [
        (&off, &disable, true),
        (&on, &disable, false),
        (&on, &enable, true),
        (&on_no_lpi, &enable, true),
        (&off, &enable, false),
        (&on, &enable_timer, true),
        (&on_no_lpi, &enable_timer, false),
        (&off, &enable_timer, false),
        (
            &on,
            &json!({"enabled": 1, "tx-lpi-enabled": 1, "tx-lpi-timer": 100}),
            false,
        ),
    ] {
        let actual = payload::call("change_nic_eee", "eee_matches", json!([state, request]))?;
        ensure!(
            actual == json!({"ok": expected}),
            "EEE match for {state} {request}: {actual}"
        );
    }
    Ok(())
}
