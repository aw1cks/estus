use crate::{catalog, payload};
use anyhow::{Result, ensure};
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_LAB_VM"]
async fn change_nic_rings() -> Result<()> {
    let guest = catalog::Guest::start_lab().await?;
    let result: Result<()> = async {
        let prepared = guest.shell(r#"set -e; /usr/bin/ip link set tune0 down; /usr/bin/ethtool -G tune0 rx 32"#).await?;
        ensure!(prepared.status.success(), "independent capability/baseline preparation failed: {:?}", prepared);
        let before = guest.shell(r#"set -e; /usr/bin/ethtool -g tune0"#).await?;
        ensure!(before.status.success(), "independent baseline query failed: {:?}", before);
        let binding = guest.binding("change_nic_rings", json!({})).await?;
        binding.reject(json!({"interface": "tune0", "rx": 0})).await?;
        binding.reject(json!({"interface": "tune0", "rx": 64, "operator_policy": {"allow_runtime_tuning": true}})).await?;
        binding.reject(json!({"interface": "management0", "rx": 64})).await?;
        let reply = binding.call(json!({"interface": "tune0", "rx": 64})).await?;
        let value = catalog::projection(&reply)?;
        ensure!(value["structured"] == true, "receipt must say the change ran over ethtool netlink: {reply}");
        ensure!(value["changed"] == true && value["verified"] == true && reply["data"]["changed"] == true, "setter must perform a meaningful verified mutation: {reply}");
        ensure!(value["before"] != value["after"], "setter only reported a no-op");
        ensure!(value["before"]["rx"] == 32 && value["after"]["rx"] == 64, "observed baseline outside request enum must retain a typed receipt");
        let after = guest.shell(r#"set -e; /usr/bin/ethtool -g tune0"#).await?;
        ensure!(after.status.success(), "independent postcondition query failed");
        ensure!(String::from_utf8_lossy(&after.stdout).split("Current hardware settings:").nth(1).is_some_and(|section| section.lines().any(|line| line.split_whitespace().collect::<Vec<_>>() == ["RX:", "64"])), "independent postcondition mismatch: {:?}", after);
        ensure!(before.stdout != after.stdout, "independent driver setting did not change");
        let noop = binding.call(json!({"interface": "tune0", "rx": 64})).await?;
        ensure!(catalog::projection(&noop)?["changed"] == false && noop["data"]["changed"] == false, "already-current request must be unchanged: {noop}");
        let alive = guest.ordinary("/usr/bin/id -u; cat /sys/class/net/management0/operstate").await?;
        ensure!(alive.status.success() && alive.stdout == b"1000\nup\n",
            "ordinary management path lost after ring tuning: {alive:?}");
        Ok(())
    }.await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}

#[test]
fn ring_state_reads_netlink_rings_and_plans_within_the_driver_maximum() -> Result<()> {
    let call =
        |function: &str, args: serde_json::Value| payload::call("change_nic_rings", function, args);
    // The kernel emits rx-max only when the driver has an RX ring.
    assert_eq!(
        call(
            "ring_rx",
            json!([{"rx-max":4096,"rx":256,"tx-max":4096,"tx":512}])
        )?,
        json!({"ok":{"rx":256,"maximum":4096}})
    );
    assert_eq!(
        call("ring_rx", json!([{"tx-max":4096,"tx":512}]))?,
        json!({"ok":null})
    );
    assert_eq!(
        call("ring_rx", json!([{"rx-max":0,"rx":0}]))?,
        json!({"ok":null})
    );
    for bad in [
        json!({"rx-max":4096}),
        json!({"rx-max":4096,"rx":-1}),
        json!({"rx-max":4096,"rx":1048577}),
        json!({"rx-max":"4096","rx":1}),
        json!([]),
    ] {
        assert_eq!(
            call("ring_rx", json!([bad.clone()]))?,
            json!({"error":"ValueError"}),
            "{bad}"
        );
    }
    let state = json!({"rx":32,"maximum":512});
    assert_eq!(
        call("plan_rx", json!([state, 64]))?,
        json!({"ok":{"rx":64}})
    );
    assert_eq!(
        call("plan_rx", json!([state, 512]))?,
        json!({"ok":{"rx":512}})
    );
    for bad in [
        json!(1024),
        json!(100),
        json!(0),
        json!("64"),
        json!(true),
        json!(null),
    ] {
        assert_eq!(
            call("plan_rx", json!([state, bad.clone()]))?,
            json!({"error":"ValueError"}),
            "{bad}"
        );
    }
    Ok(())
}
