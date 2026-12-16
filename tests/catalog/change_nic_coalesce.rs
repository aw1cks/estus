use crate::{catalog, payload};
use anyhow::{Result, ensure};
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_LAB_VM"]
async fn change_nic_coalesce() -> Result<()> {
    let guest = catalog::Guest::start_lab().await?;
    let result: Result<()> = async {
        let prepared = guest.shell(r#"set -e; /usr/bin/ip link set tune0 down; /usr/bin/ethtool -C tune0 tx-frames 1"#).await?;
        ensure!(prepared.status.success(), "independent capability/baseline preparation failed: {:?}", prepared);
        let before = guest.shell(r#"set -e; /usr/bin/ethtool -c tune0"#).await?;
        ensure!(before.status.success(), "independent baseline query failed: {:?}", before);
        let binding = guest.binding("change_nic_coalesce", json!({})).await?;
        binding.reject(json!({"interface": "tune0", "tx_frames": 2})).await?;
        binding.reject(json!({"interface": "tune0", "tx_frames": 0, "operator_policy": {"allow_runtime_tuning": true}})).await?;
        binding.reject(json!({"interface": "management0", "tx_frames": 0})).await?;
        let reply = binding.call(json!({"interface": "tune0", "tx_frames": 0})).await?;
        let value = catalog::projection(&reply)?;
        ensure!(value["structured"] == true, "receipt must say the change ran over ethtool netlink: {reply}");
        ensure!(value["changed"] == true && value["verified"] == true && reply["data"]["changed"] == true, "setter must perform a meaningful verified mutation: {reply}");
        ensure!(value["before"] != value["after"], "setter only reported a no-op");
        let after = guest.shell(r#"set -e; /usr/bin/ethtool -c tune0"#).await?;
        ensure!(after.status.success(), "independent postcondition query failed");
        ensure!(String::from_utf8_lossy(&after.stdout).lines().any(|line| line.split_whitespace().collect::<Vec<_>>() == ["tx-frames:", "0"]), "independent postcondition mismatch: {:?}", after);
        ensure!(before.stdout != after.stdout, "independent driver setting did not change");
        let noop = binding.call(json!({"interface": "tune0", "tx_frames": 0})).await?;
        ensure!(catalog::projection(&noop)?["changed"] == false && noop["data"]["changed"] == false, "already-current request must be unchanged: {noop}");
        let alive = guest.ordinary("/usr/bin/id -u; cat /sys/class/net/management0/operstate").await?;
        ensure!(alive.status.success() && alive.stdout == b"1000\nup\n",
            "ordinary management path lost after coalescing change: {alive:?}");
        Ok(())
    }.await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}

#[test]
fn tx_frames_reads_netlink_coalesce_and_plans_the_reviewed_values() -> Result<()> {
    let call = |function: &str, args: serde_json::Value| {
        payload::call("change_nic_coalesce", function, args)
    };
    // `ethtool -c` shows the kernel's tx-max-frames as tx-frames; the kernel omits it when unsupported.
    assert_eq!(
        call("tx_frames", json!([{"tx-max-frames":1,"rx-max-frames":0}]))?,
        json!({"ok":1})
    );
    assert_eq!(
        call("tx_frames", json!([{"tx-max-frames":0}]))?,
        json!({"ok":0})
    );
    assert_eq!(
        call("tx_frames", json!([{"rx-max-frames":0}]))?,
        json!({"ok":null})
    );
    for bad in [
        json!({"tx-max-frames":-1}),
        json!({"tx-max-frames":1048577}),
        json!({"tx-max-frames":"1"}),
        json!({"tx-max-frames":true}),
        json!([]),
    ] {
        assert_eq!(
            call("tx_frames", json!([bad.clone()]))?,
            json!({"error":"ValueError"}),
            "{bad}"
        );
    }
    assert_eq!(
        call("plan_tx_frames", json!([0]))?,
        json!({"ok":{"tx-max-frames":0}})
    );
    assert_eq!(
        call("plan_tx_frames", json!([1]))?,
        json!({"ok":{"tx-max-frames":1}})
    );
    for bad in [json!(2), json!(-1), json!("1"), json!(true), json!(null)] {
        assert_eq!(
            call("plan_tx_frames", json!([bad.clone()]))?,
            json!({"error":"ValueError"}),
            "{bad}"
        );
    }
    Ok(())
}

#[test]
fn adaptive_tx_coalescing_is_refused_before_any_mutation() -> Result<()> {
    let call = |function: &str, args: serde_json::Value| {
        payload::call("change_nic_coalesce", function, args)
    };
    // fixtures/host-01/mlx5_core-eth01_mlx/coalesce.json: DIM keeps tx-max-frames.
    let mlx5 = json!({"rx-usecs":8,"rx-max-frames":128,"tx-usecs":8,"tx-max-frames":128,
        "use-adaptive-rx":1,"use-adaptive-tx":1,"use-cqe-mode-tx":0,"use-cqe-mode-rx":1});
    assert_eq!(
        call("require_static_tx", json!([mlx5.clone()]))?,
        json!({"error":"ValueError"})
    );
    let mut off = mlx5;
    off["use-adaptive-tx"] = json!(0);
    assert_eq!(call("require_static_tx", json!([off]))?, json!({"ok":null}));
    // fixtures/host-06/igb-eth06ig/coalesce.json: no tx-max-frames, so the collector
    // refuses unsupported_platform instead of sending the rejected attribute.
    let igb = json!({"rx-usecs":3,"tx-usecs":0});
    assert_eq!(call("tx_frames", json!([igb.clone()]))?, json!({"ok":null}));
    assert_eq!(call("require_static_tx", json!([igb]))?, json!({"ok":null}));
    for bad in [json!(2), json!("1"), json!(true)] {
        assert_eq!(
            call(
                "require_static_tx",
                json!([{"tx-max-frames":1,"use-adaptive-tx":bad.clone()}])
            )?,
            json!({"error":"ValueError"}),
            "{bad}"
        );
    }
    Ok(())
}
