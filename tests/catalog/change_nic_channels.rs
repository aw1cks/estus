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
fn channel_parser_reads_all_five_geometries_and_plans_only_reported_axes() -> Result<()> {
    let mlx5 = "Channel parameters for ens2f0np0:\nPre-set maximums:\nRX:\t\tn/a\nTX:\t\tn/a\nOther:\t\tn/a\nCombined:\t32\nCurrent hardware settings:\nRX:\t\tn/a\nTX:\t\tn/a\nOther:\t\tn/a\nCombined:\t32\n";
    let igb = "Channel parameters for ens10f0:\nPre-set maximums:\nRX:\t\tn/a\nTX:\t\tn/a\nOther:\t\t1\nCombined:\t8\nCurrent hardware settings:\nRX:\t\tn/a\nTX:\t\tn/a\nOther:\t\t1\nCombined:\t8\n";
    let ice = "Channel parameters for ens21f0np0:\nPre-set maximums:\nRX:\t\t32\nTX:\t\t32\nOther:\t\t1\nCombined:\t32\nCurrent hardware settings:\nRX:\t\t0\nTX:\t\t0\nOther:\t\t1\nCombined:\t32\n";
    let bnxt = "Channel parameters for ens10f0np0:\nPre-set maximums:\nRX:\t\t37\nTX:\t\t37\nOther:\t\tn/a\nCombined:\t74\nCurrent hardware settings:\nRX:\t\t0\nTX:\t\t0\nOther:\t\tn/a\nCombined:\t8\n";
    let tg3 = "Channel parameters for ens15f0:\nPre-set maximums:\nRX:\t\t4\nTX:\t\t4\nOther:\t\tn/a\nCombined:\t\tn/a\nCurrent hardware settings:\nRX:\t\t4\nTX:\t\t1\nOther:\t\tn/a\nCombined:\tn/a\n";
    let parse = |text: &str| payload::call("change_nic_channels", "parse_channels", json!([text]));
    let m = json!({"rx":null,"tx":null,"other":null,"combined":32});
    assert_eq!(parse(mlx5)?, json!({"ok":{"maximum":m,"current":m}}));
    assert_eq!(
        parse(igb)?,
        json!({"ok":{"maximum":{"rx":null,"tx":null,"other":1,"combined":8},"current":{"rx":null,"tx":null,"other":1,"combined":8}}})
    );
    assert_eq!(
        parse(ice)?,
        json!({"ok":{"maximum":{"rx":32,"tx":32,"other":1,"combined":32},"current":{"rx":0,"tx":0,"other":1,"combined":32}}})
    );
    assert_eq!(
        parse(bnxt)?,
        json!({"ok":{"maximum":{"rx":37,"tx":37,"other":null,"combined":74},"current":{"rx":0,"tx":0,"other":null,"combined":8}}})
    );
    let tg3_parsed = json!({"maximum":{"rx":4,"tx":4,"other":null,"combined":null},"current":{"rx":4,"tx":1,"other":null,"combined":null}});
    assert_eq!(parse(tg3)?, json!({"ok":tg3_parsed}));
    let plan = |parsed: &serde_json::Value, requested: serde_json::Value| {
        payload::call(
            "change_nic_channels",
            "plan_channels",
            json!([parsed, requested]),
        )
    };
    // mlx5_core: combined only; rx/tx/other are n/a and refused.
    assert_eq!(
        plan(&json!({"maximum":m,"current":m}), json!({"combined":31}))?,
        json!({"ok":["combined","31"]})
    );
    assert_eq!(
        plan(&json!({"maximum":m,"current":m}), json!({"rx":2}))?,
        json!({"error":"ValueError"})
    );
    assert_eq!(
        plan(&json!({"maximum":m,"current":m}), json!({"combined":33}))?,
        json!({"error":"ValueError"})
    );
    assert_eq!(
        plan(&json!({"maximum":m,"current":m}), json!({}))?,
        json!({"error":"ValueError"})
    );
    // tg3: RX/TX only; combined is n/a, rx and tx are set together in a fixed order.
    assert_eq!(
        plan(&tg3_parsed, json!({"tx":2,"rx":3}))?,
        json!({"ok":["rx","3","tx","2"]})
    );
    assert_eq!(
        plan(&tg3_parsed, json!({"combined":2}))?,
        json!({"error":"ValueError"})
    );
    assert_eq!(
        plan(&tg3_parsed, json!({"rx":5}))?,
        json!({"error":"ValueError"})
    );
    for bad in [
        "".to_owned(),
        mlx5.replace("Combined:\t32\nCurrent", "Current"),
        mlx5.replacen("RX:\t\tn/a", "RX:\t\tx", 1),
        mlx5.replacen("Other:\t\tn/a", "Other:\t\tn/a\nOther:\t\tn/a", 1),
        mlx5.replacen("RX:\t\tn/a", "RX:\t\t4", 1),
        tg3.replace("4\nTX:\t\t4", "n/a\nTX:\t\tn/a")
            .replace("RX:\t\t4\nTX:\t\t1", "RX:\t\tn/a\nTX:\t\tn/a"),
        format!("{mlx5}{}", " ".repeat(65536)),
    ] {
        assert_eq!(
            parse(&bad)?,
            json!({"error":"ValueError"}),
            "input: {bad:?}"
        );
    }
    Ok(())
}
