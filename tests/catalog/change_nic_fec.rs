use crate::{catalog, payload};
use anyhow::{Result, ensure};
use serde_json::json;

async fn assert_native_fec(guest: &catalog::Guest, mode: &str) -> Result<()> {
    let output = guest.shell("/usr/bin/ethtool --show-fec fec0").await?;
    ensure!(
        output.status.success(),
        "independent FEC query failed: {output:?}"
    );
    let text = String::from_utf8(output.stdout)?;
    for label in ["Supported/Configured FEC encodings", "Active FEC encoding"] {
        let mut values = text.lines().filter_map(|line| {
            let (name, value) = line.trim().split_once(':')?;
            (name == label).then_some(value.trim())
        });
        ensure!(
            values.next() == Some(mode) && values.next().is_none(),
            "independent {label} mismatch: {text}"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_LAB_VM"]
async fn change_nic_fec() -> Result<()> {
    let guest = catalog::Guest::start_lab().await?;
    let result: Result<()> = async {
        let prepared = guest.shell("/usr/bin/ethtool --set-fec fec0 encoding off").await?;
        ensure!(prepared.status.success(), "independent FEC baseline preparation failed: {prepared:?}");
        assert_native_fec(&guest, "Off").await?;
        let binding = guest.binding("change_nic_fec", json!({})).await?;
        binding.reject(json!({"interface": "fec0", "mode": "auto"})).await?;
        binding.reject(json!({"interface": "fec0", "mode": "rs", "operator_policy": {"allow_runtime_tuning": true, "modes": ["rs"]}})).await?;
        binding.reject(json!({"interface": "management0", "mode": "rs"})).await?;
        let reply = binding.call(json!({"interface": "fec0", "mode": "rs"})).await?;
        let value = catalog::projection(&reply)?;
        ensure!(value == &json!({
            "interface": "fec0", "driver": "netdevsim", "structured": true,
            "before": {"configured": ["off"], "active": "off"},
            "after": {"configured": ["rs"], "active": "rs"},
            "changed": true, "verified": true, "persistence": "runtime_only"
        }), "complete verified FEC mutation projection: {value}");
        ensure!(reply["data"]["changed"] == true, "FEC change evidence lost");
        assert_native_fec(&guest, "RS").await?;
        let ordinary = guest.ordinary("/usr/bin/id -u; cat /sys/class/net/management0/operstate").await?;
        ensure!(ordinary.status.success() && ordinary.stdout == b"1000\nup\n", "ordinary management SSH must survive FEC tuning: {ordinary:?}");
        let noop = binding.call(json!({"interface": "fec0", "mode": "rs"})).await?;
        let value = catalog::projection(&noop)?;
        ensure!(value == &json!({
            "interface": "fec0", "driver": "netdevsim", "structured": true,
            "before": {"configured": ["rs"], "active": "rs"},
            "after": {"configured": ["rs"], "active": "rs"},
            "changed": false, "verified": true, "persistence": "runtime_only"
        }), "already-current FEC request must be unchanged: {value}");
        ensure!(noop["data"]["changed"] == false, "FEC no-op reported a change");
        assert_native_fec(&guest, "RS").await?;
        let reverse = binding.call(json!({"interface": "fec0", "mode": "off"})).await?;
        let value = catalog::projection(&reverse)?;
        ensure!(value == &json!({
            "interface": "fec0", "driver": "netdevsim", "structured": true,
            "before": {"configured": ["rs"], "active": "rs"},
            "after": {"configured": ["off"], "active": "off"},
            "changed": true, "verified": true, "persistence": "runtime_only"
        }), "explicit reverse operation must really restore off: {value}");
        ensure!(reverse["data"]["changed"] == true, "FEC reverse change evidence lost");
        assert_native_fec(&guest, "Off").await?;
        Ok(())
    }.await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}

#[test]
fn fec_state_maps_decoded_netlink_replies() -> Result<()> {
    for (reply, expected) in [
        (
            json!({"modes": ["RS"], "auto": 0, "active": 50}),
            json!({"configured": ["rs"], "active": "rs"}),
        ),
        (
            json!({"modes": ["None"], "auto": 0, "active": 49}),
            json!({"configured": ["off"], "active": "off"}),
        ),
        (
            json!({"modes": [], "auto": 0}),
            json!({"configured": ["none"], "active": "none"}),
        ),
        (
            json!({"modes": ["LLRS", "RS", "BASER"], "auto": 1, "active": 51}),
            json!({"configured": ["auto", "rs", "baser", "llrs"], "active": "baser"}),
        ),
        (
            json!({"modes": ["bit50"], "auto": 0, "active": 125}),
            json!({"configured": ["rs"], "active": "none"}),
        ),
    ] {
        let actual = payload::call("change_nic_fec", "fec_state", json!([reply]))?;
        ensure!(
            actual == json!({"ok": expected}),
            "FEC mapping changed for {reply}: {actual}"
        );
    }
    Ok(())
}

#[test]
fn fec_auto_reverts_with_every_encoding_off_and_is_verified_by_the_auto_flag() -> Result<()> {
    // host-01 mlx5_core 100G after the revert: modes [], auto 1, active absent while retraining.
    let retraining = json!({"modes": [], "auto": 1});
    let state = payload::call("change_nic_fec", "fec_state", json!([retraining]))?;
    ensure!(
        state == json!({"ok": {"configured": ["auto"], "active": "none"}}),
        "auto readback mapping: {state}"
    );
    // ice lists the encodings it picks from next to auto.
    let ice = json!({"configured": ["auto", "rs", "baser"], "active": "off"});
    for (state, mode, expected) in [
        (
            json!({"configured": ["auto"], "active": "none"}),
            "auto",
            true,
        ),
        (ice, "auto", true),
        (json!({"configured": ["rs"], "active": "rs"}), "auto", false),
        (
            json!({"configured": ["none"], "active": "none"}),
            "auto",
            false,
        ),
        (json!({"configured": ["rs"], "active": "rs"}), "rs", true),
        (
            json!({"configured": ["auto", "rs"], "active": "rs"}),
            "rs",
            false,
        ),
    ] {
        let actual = payload::call("change_nic_fec", "fec_matches", json!([state, mode]))?;
        ensure!(
            actual == json!({"ok": expected}),
            "FEC match for {state} {mode}: {actual}"
        );
    }
    Ok(())
}

#[test]
fn fec_settling_status_handles_link_down_before_change() -> Result<()> {
    for (changed, before, after, active, expect_settling) in [
        (false, json!(0), json!(0), "none", false),
        (true, json!(0), json!(0), "none", false),
        (true, json!(1), json!(0), "none", true),
        (true, json!(1), json!(1), "none", true),
        (true, json!(null), json!(0), "none", true),
        (true, json!(1), json!(1), "rs", false),
    ] {
        let actual = payload::call(
            "change_nic_fec",
            "settling_status",
            json!([changed, before, after, active]),
        )?;
        ensure!(
            actual["ok"][0] == json!(expect_settling),
            "settling_status({changed}, {before}, {after}, {active}): {actual}"
        );
    }
    Ok(())
}

#[test]
fn fec_state_refuses_incomplete_or_ambiguous_replies() -> Result<()> {
    for reply in [
        json!({"auto": 0, "active": 50}),
        json!({"modes": ["RS", "rs"], "auto": 0, "active": 50}),
        json!({"modes": ["Future"], "auto": 0, "active": 50}),
        json!({"modes": ["RS"], "auto": 2, "active": 50}),
        json!({"modes": ["RS"], "auto": "1", "active": 50}),
        json!({"modes": ["RS", "None", "BASER", "LLRS", "a", "b", "c", "d", "e"]}),
        json!("RS"),
    ] {
        let actual = payload::call("change_nic_fec", "fec_state", json!([reply]))?;
        ensure!(
            actual == json!({"error": "ValueError"}),
            "unsafe FEC reply accepted ({reply}): {actual}"
        );
    }
    Ok(())
}

#[test]
fn fec_default_route_carriers_are_found_in_ipv4_and_ipv6_tables() -> Result<()> {
    let ipv4 = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\nbond0\t00000000\t0100000A\t0003\t0\t0\t300\t00000000\t0\t0\t0\nens2f1np1\t0000FEA9\t00000000\t0001\t0\t0\t1002\t0000FFFF\t0\t0\t0\n";
    let ipv6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 ens21f0np0\nfe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 ens2f1np1\n";
    assert_eq!(
        payload::call(
            "change_nic_fec",
            "default_route_devices",
            json!([ipv4, ipv6])
        )?,
        json!({"ok":["bond0", "ens21f0np0"]})
    );
    assert_eq!(
        payload::call("change_nic_fec", "default_route_devices", json!(["", ""]))?,
        json!({"ok":[]})
    );
    Ok(())
}
