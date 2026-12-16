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
            "interface": "fec0", "driver": "netdevsim",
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
            "interface": "fec0", "driver": "netdevsim",
            "before": {"configured": ["rs"], "active": "rs"},
            "after": {"configured": ["rs"], "active": "rs"},
            "changed": false, "verified": true, "persistence": "runtime_only"
        }), "already-current FEC request must be unchanged: {value}");
        ensure!(noop["data"]["changed"] == false, "FEC no-op reported a change");
        assert_native_fec(&guest, "RS").await?;
        let reverse = binding.call(json!({"interface": "fec0", "mode": "off"})).await?;
        let value = catalog::projection(&reverse)?;
        ensure!(value == &json!({
            "interface": "fec0", "driver": "netdevsim",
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
fn fec_set_parser_normalizes_driver_encodings() -> Result<()> {
    for (text, expected) in [
        (
            "FEC parameters for fec0:\nSupported/Configured FEC encodings: RS\nActive FEC encoding: RS\n",
            json!({"configured": ["rs"], "active": "rs"}),
        ),
        (
            "Supported/Configured FEC encodings: Off\nActive FEC encoding: Off\n",
            json!({"configured": ["off"], "active": "off"}),
        ),
        (
            "Supported/Configured FEC encodings: None\nActive FEC encoding: None\n",
            json!({"configured": ["none"], "active": "none"}),
        ),
        (
            "Supported/Configured FEC encodings: Auto RS BaseR LLRS\nActive FEC encoding: BaseR\n",
            json!({"configured": ["auto", "rs", "baser", "llrs"], "active": "baser"}),
        ),
    ] {
        let actual = payload::call("change_nic_fec", "parse_fec", json!([text]))?;
        ensure!(
            actual == json!({"ok": expected}),
            "FEC parser normalization changed for {text:?}: {actual}"
        );
    }
    Ok(())
}

#[test]
fn fec_set_parser_refuses_incomplete_or_ambiguous_observations() -> Result<()> {
    let oversized = format!(
        "{}\nSupported/Configured FEC encodings: RS\nActive FEC encoding: RS\n",
        " ".repeat(65537)
    );
    for text in [
        "Supported/Configured FEC encodings: RS\n",
        "Supported/Configured FEC encodings: RS\nActive FEC encoding: RS\nActive FEC encoding: Off\n",
        "Supported/Configured FEC encodings: RS\nSupported/Configured FEC encodings: Off\nActive FEC encoding: RS\n",
        "Supported/Configured FEC encodings: RS RS\nActive FEC encoding: RS\n",
        "Supported/Configured FEC encodings: RS\nActive FEC encoding: RS Off\n",
        "Supported/Configured FEC encodings: Future\nActive FEC encoding: RS\n",
        "Supported/Configured FEC encodings: RS\nActive FEC encoding: Future\n",
        "Supported/Configured FEC encodings: \nActive FEC encoding: RS\n",
        oversized.as_str(),
    ] {
        let actual = payload::call("change_nic_fec", "parse_fec", json!([text]))?;
        ensure!(
            actual == json!({"error": "ValueError"}),
            "unsafe FEC observation accepted ({} bytes): {actual}",
            text.len()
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
