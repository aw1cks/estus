use crate::{catalog, payload};
use anyhow::{Result, ensure};
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_LAB_VM"]
async fn change_nic_rss() -> Result<()> {
    let guest = catalog::Guest::start_lab().await?;
    let result: Result<()> = async {
        let prepared = guest.shell(r#"set -e; /usr/bin/ip link set tune0 down; /usr/bin/ethtool -X tune0 hkey 6d:5a:56:da:25:5b:0e:c2:41:67:25:3d:43:a3:8f:b0:d0:ca:2b:cb:ae:7b:30:b4:77:cb:2d:a3:80:30:f2:0c:6a:42:b7:3b:be:ac:01:fa"#).await?;
        ensure!(prepared.status.success(), "independent capability/baseline preparation failed: {:?}", prepared);
        let before = guest.shell(r#"set -e; /usr/bin/ethtool -x tune0"#).await?;
        ensure!(before.status.success(), "independent baseline query failed: {:?}", before);
        let binding = guest.binding("change_nic_rss", json!({})).await?;
        binding.reject(json!({"interface": "tune0", "preset": "arbitrary"})).await?;
        binding.reject(json!({"interface": "tune0", "preset": "rotated", "operator_policy": {"allow_runtime_tuning": true}})).await?;
        binding.reject(json!({"interface": "management0", "preset": "rotated"})).await?;
        let reply = binding.call(json!({"interface": "tune0", "preset": "rotated"})).await?;
        let value = catalog::projection(&reply)?;
        ensure!(value["structured"] == true, "receipt must say the change ran over netlink or the ethtool ioctl: {reply}");
        ensure!(value["changed"] == true && value["verified"] == true && reply["data"]["changed"] == true, "setter must perform a meaningful verified mutation: {reply}");
        ensure!(value["before"] != value["after"], "setter only reported a no-op");
        let after = guest.shell(r#"set -e; /usr/bin/ethtool -x tune0"#).await?;
        ensure!(after.status.success(), "independent postcondition query failed");
        ensure!(String::from_utf8_lossy(&after.stdout).split("RSS hash key:").nth(1).and_then(|section| section.lines().find(|line| !line.trim().is_empty())).is_some_and(|line| line.trim() == "5a:56:da:25:5b:0e:c2:41:67:25:3d:43:a3:8f:b0:d0:ca:2b:cb:ae:7b:30:b4:77:cb:2d:a3:80:30:f2:0c:6a:42:b7:3b:be:ac:01:fa:6d"), "independent postcondition mismatch: {:?}", after);
        ensure!(before.stdout != after.stdout, "independent driver setting did not change");
        let noop = binding.call(json!({"interface": "tune0", "preset": "rotated"})).await?;
        ensure!(catalog::projection(&noop)?["changed"] == false && noop["data"]["changed"] == false, "already-current request must be unchanged: {noop}");
        let alive = guest.ordinary("/usr/bin/id -u; cat /sys/class/net/management0/operstate").await?;
        ensure!(alive.status.success() && alive.stdout == b"1000\nup\n",
            "ordinary management path lost after RSS change: {alive:?}");
        Ok(())
    }.await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}

#[test]
fn rss_key_reads_netlink_hkey_and_plans_only_reviewed_presets() -> Result<()> {
    let call =
        |function: &str, args: serde_json::Value| payload::call("change_nic_rss", function, args);
    // The bridge cannot return bytes, so successful key reads and presets are covered by
    // src/native_payload/test_collectors_changenicb.py; here: absence, bounds and the digest.
    let standard: Vec<u8> = (0..40).map(|n| (n * 7 + 1) as u8).collect();
    // The kernel omits hkey when the driver has no hash key.
    assert_eq!(
        call("rss_key", json!([{"hfunc": "toeplitz"}]))?,
        json!({"ok":null})
    );
    for bad in [
        payload::bytes(&standard[..39]),
        payload::bytes(&[0; 52]),
        payload::bytes(&[]),
    ] {
        assert_eq!(
            call("rss_key", json!([{"hkey": bad.clone()}]))?,
            json!({"error":"ValueError"}),
            "{bad}"
        );
    }
    assert_eq!(call("rss_key", json!([[]]))?, json!({"error":"ValueError"}));
    for bad in [json!("arbitrary"), json!(""), json!(null), json!(1)] {
        assert_eq!(
            call("plan_key", json!([bad.clone()]))?,
            json!({"error":"ValueError"}),
            "{bad}"
        );
    }
    use sha2::{Digest, Sha256};
    assert_eq!(
        call("summary", json!([payload::bytes(&standard)]))?,
        json!({"ok":{"key_bytes":40,"key_sha256":hex::encode(Sha256::digest(&standard))}})
    );
    Ok(())
}
