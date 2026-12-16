use crate::{catalog, payload};
use anyhow::{Result, ensure};
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_LAB_VM"]
async fn change_nic_channels() -> Result<()> {
    let guest = catalog::Guest::start_lab().await?;
    let result: Result<()> = async {
        let prepared = guest.shell(r#"set -e; /usr/bin/ip link add queue0 address 52:54:00:12:34:59 numrxqueues 4 numtxqueues 4 type veth peer name queuepeer0 numrxqueues 4 numtxqueues 4; /usr/bin/ethtool -L queue0 rx 4 tx 4"#).await?;
        ensure!(prepared.status.success(), "independent capability/baseline preparation failed: {:?}", prepared);
        let before = guest.shell(r#"set -e; /usr/bin/ethtool -l queue0"#).await?;
        ensure!(before.status.success(), "independent baseline query failed: {:?}", before);
        let binding = guest.binding("change_nic_channels", json!({})).await?;
        binding.reject(json!({"interface": "queue0", "rx": 5})).await?;
        binding.reject(json!({"interface": "queue0", "rx": 2, "operator_policy": {"allow_runtime_tuning": true}})).await?;
        binding.reject(json!({"interface": "management0", "rx": 2})).await?;
        let reply = binding.call(json!({"interface": "queue0", "rx": 2})).await?;
        let value = catalog::projection(&reply)?;
        ensure!(value["structured"] == true, "receipt must say the change ran over ethtool netlink: {reply}");
        ensure!(value["changed"] == true && value["verified"] == true && reply["data"]["changed"] == true, "setter must perform a meaningful verified mutation: {reply}");
        ensure!(value["before"] != value["after"], "setter only reported a no-op");
        let after = guest.shell(r#"set -e; /usr/bin/ethtool -l queue0"#).await?;
        ensure!(after.status.success(), "independent postcondition query failed");
        ensure!(String::from_utf8_lossy(&after.stdout).split("Current hardware settings:").nth(1).is_some_and(|section| section.lines().any(|line| line.split_whitespace().collect::<Vec<_>>() == ["RX:", "2"])), "independent postcondition mismatch: {:?}", after);
        ensure!(before.stdout != after.stdout, "independent driver setting did not change");
        let noop = binding.call(json!({"interface": "queue0", "rx": 2})).await?;
        ensure!(catalog::projection(&noop)?["changed"] == false && noop["data"]["changed"] == false, "already-current request must be unchanged: {noop}");
        ensure!(value["before"]["rx"] == 4 && value["after"]["rx"] == 2 && value["after"]["tx"] == 4, "RX-only change must preserve actual TX channels");
        let queues = guest.shell("find /sys/class/net/queue0/queues -maxdepth 1 -name 'rx-*' | wc -l").await?;
        ensure!(queues.status.success() && String::from_utf8_lossy(&queues.stdout).trim() == "2", "kernel active RX queues did not change");
        let alive = guest.ordinary("/usr/bin/id -u; cat /sys/class/net/management0/operstate").await?;
        ensure!(alive.status.success() && alive.stdout == b"1000\nup\n",
            "ordinary management path lost after channel tuning: {alive:?}");
        Ok(())
    }.await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}

#[test]
fn channel_state_reads_all_five_geometries_and_plans_only_reported_axes() -> Result<()> {
    // Decoded ethtool netlink channels-get replies: the kernel emits an axis only when the
    // driver has it, so an absent axis (or a maximum of 0) is one the driver lacks.
    let state = |reply: serde_json::Value| {
        payload::call("change_nic_channels", "channel_state", json!([reply]))
    };
    let m = json!({"rx":null,"tx":null,"other":null,"combined":32});
    assert_eq!(
        state(json!({"combined-max":32,"combined-count":32}))?,
        json!({"ok":{"maximum":m,"current":m}})
    );
    let igb = state(
        json!({"other-max":1,"other-count":1,"combined-max":8,"combined-count":8,"rx-max":0,"tx-max":0}),
    )?;
    assert_eq!(
        igb,
        json!({"ok":{"maximum":{"rx":null,"tx":null,"other":1,"combined":8},"current":{"rx":null,"tx":null,"other":1,"combined":8}}})
    );
    let ice = state(
        json!({"rx-max":32,"rx-count":0,"tx-max":32,"tx-count":0,"other-max":1,"other-count":1,"combined-max":32,"combined-count":32}),
    )?;
    assert_eq!(
        ice,
        json!({"ok":{"maximum":{"rx":32,"tx":32,"other":1,"combined":32},"current":{"rx":0,"tx":0,"other":1,"combined":32}}})
    );
    let bnxt = state(
        json!({"rx-max":37,"rx-count":0,"tx-max":37,"tx-count":0,"combined-max":74,"combined-count":8}),
    )?;
    assert_eq!(
        bnxt,
        json!({"ok":{"maximum":{"rx":37,"tx":37,"other":null,"combined":74},"current":{"rx":0,"tx":0,"other":null,"combined":8}}})
    );
    let tg3_state = json!({"maximum":{"rx":4,"tx":4,"other":null,"combined":null},"current":{"rx":4,"tx":1,"other":null,"combined":null}});
    assert_eq!(
        state(json!({"rx-max":4,"rx-count":4,"tx-max":4,"tx-count":1}))?,
        json!({"ok":tg3_state})
    );
    // A driver with no channel axis at all parses to all-null; main() refuses it as unsupported.
    let none = json!({"rx":null,"tx":null,"other":null,"combined":null});
    assert_eq!(
        state(json!({}))?,
        json!({"ok":{"maximum":none,"current":none}})
    );
    for bad in [
        json!({"rx-max":4}),
        json!({"rx-max":4,"rx-count":-1}),
        json!({"rx-max":4,"rx-count":1048577}),
        json!({"rx-max":"4","rx-count":1}),
        json!({"combined-max":1.5,"combined-count":1}),
        json!([]),
    ] {
        assert_eq!(state(bad.clone())?, json!({"error":"ValueError"}), "{bad}");
    }

    let plan = |parsed: &serde_json::Value, requested: serde_json::Value| {
        payload::call(
            "change_nic_channels",
            "plan_channels",
            json!([parsed, requested]),
        )
    };
    let mlx5 = json!({"maximum":m,"current":m});
    assert_eq!(
        plan(&mlx5, json!({"combined":8}))?,
        json!({"ok":{"combined-count":8}})
    );
    assert_eq!(
        plan(&mlx5, json!({"combined":32}))?,
        json!({"ok":{"combined-count":32}})
    );
    // mlx5_core: combined only; rx/tx/other are absent and refused, even at 0.
    for axis in ["rx", "tx", "other"] {
        assert_eq!(plan(&mlx5, json!({axis:0}))?, json!({"error":"ValueError"}));
    }
    assert_eq!(
        plan(&mlx5, json!({"combined":33}))?,
        json!({"error":"ValueError"})
    );
    // tg3: RX/TX only; combined is absent, rx and tx are set together.
    let tg3 = json!({"maximum":{"rx":4,"tx":4,"other":null,"combined":null},"current":{"rx":4,"tx":1,"other":null,"combined":null}});
    assert_eq!(
        plan(&tg3, json!({"tx":4,"rx":2}))?,
        json!({"ok":{"rx-count":2,"tx-count":4}})
    );
    assert_eq!(
        plan(&tg3, json!({"combined":1}))?,
        json!({"error":"ValueError"})
    );
    assert_eq!(plan(&tg3, json!({"rx":5}))?, json!({"error":"ValueError"}));
    for bad in [
        json!({}),
        json!({"rx":-1}),
        json!({"rx":1048577}),
        json!({"rx":true}),
        json!({"rx":"1"}),
        json!({"bogus":1}),
    ] {
        assert_eq!(
            plan(&tg3, bad.clone())?,
            json!({"error":"ValueError"}),
            "{bad}"
        );
    }
    Ok(())
}
