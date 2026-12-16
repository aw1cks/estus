use crate::catalog;
use crate::payload;
use anyhow::{Context, Result, ensure};
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_VM"]
async fn change_kernel_module_unload() -> Result<()> {
    let guest = catalog::Guest::start().await?;
    let result: Result<()> = async {
        let binding = guest
            .binding("change_kernel_module_unload", json!({}))
            .await?;
        binding.reject(json!({"name":"dummy","force":true})).await?;
        let prepare = guest
            .shell("/usr/bin/ip link delete catalog0; test -d /sys/module/dummy")
            .await?;
        ensure!(prepare.status.success(), "dummy module not loaded");
        let envelope = binding.call(json!({"name":"dummy"})).await?;
        let p = catalog::projection(&envelope)?;
        ensure!(
            p["outcome"] == "verified" && p["loaded_before"] == true && p["loaded_after"] == false,
            "no actual unload transition"
        );
        ensure!(
            p["removed_modules"]
                .as_array()
                .context("removed delta absent")?
                .iter()
                .any(|v| v == "dummy"),
            "removed dummy not tracked"
        );
        let oracle = guest
            .shell("test ! -d /sys/module/dummy; ! grep -q '^dummy ' /proc/modules")
            .await?;
        ensure!(oracle.status.success(), "module remains loaded");
        ensure!(
            envelope["data"]["changed"] == true,
            "actual removal reported no change"
        );
        let repeated = binding.call(json!({"name":"dummy"})).await?;
        let p = catalog::projection(&repeated)?;
        ensure!(
            p["outcome"] == "verified" && p["loaded_before"] == false && p["loaded_after"] == false,
            "already-absent observation incorrect"
        );
        ensure!(
            repeated["data"]["changed"] == false,
            "already-absent no-effect request falsely reported a change"
        );
        Ok(())
    }
    .await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}

const REAL_PROC_MODULES: &str = "mlx5_core 2977792 2 mlx5_ib,mlx5_fwctl, Live 0x0000000000000000 (OE)\nexanic 163840 2 exasock, Live 0x0000000000000000 (OE)\nice 1290240 0 - Live 0x0000000000000000\ndummy 16384 0 - Live 0x0000000000000000\n";

#[test]
fn unload_precheck_refuses_referenced_modules_and_dependents() -> Result<()> {
    let parsed = payload::call(
        "change_kernel_module_unload",
        "parse_proc_modules",
        json!([REAL_PROC_MODULES]),
    )?;
    let table = &parsed["ok"];
    ensure!(
        table["mlx5_core"]["holders"] == json!(["mlx5_ib", "mlx5_fwctl"])
            && table["ice"]["holders"] == json!([]),
        "{parsed}"
    );
    let busy = payload::call(
        "change_kernel_module_unload",
        "usage_blockers",
        json!([table["exanic"]]),
    )?;
    ensure!(
        busy["ok"].as_array().map(Vec::len) == Some(2),
        "referenced module with dependents not refused: {busy}"
    );
    let free = payload::call(
        "change_kernel_module_unload",
        "usage_blockers",
        json!([table["dummy"]]),
    )?;
    ensure!(free == json!({"ok":[]}), "idle module refused: {free}");
    Ok(())
}

#[test]
fn unload_precheck_refuses_up_addressed_or_default_route_interfaces() -> Result<()> {
    let links = json!([
        {},
        {"ifname":"dummy0","flags":["BROADCAST","NOARP"],"operstate":"DOWN","linkinfo":{"info_kind":"dummy"},"addr_info":[]},
        {"ifname":"catalog0","flags":["BROADCAST","NOARP","UP","LOWER_UP"],"linkinfo":{"info_kind":"dummy"},"addr_info":[{"local":"192.0.2.1"}]},
        {"ifname":"ens1f0","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],"addr_info":[]},
        {"ifname":"ens2f1","flags":["BROADCAST","MULTICAST"],"addr_info":[]}
    ]);
    let drivers = json!({"ens1f0":"ice","ens2f1":"mlx5_core"});
    let call = |name: &str, defaults: serde_json::Value| {
        payload::call(
            "change_kernel_module_unload",
            "interface_blockers",
            json!([links, defaults, name, drivers]),
        )
    };
    ensure!(
        call("dummy", json!([]))?["ok"].as_array().map(Vec::len) == Some(2),
        "up+addressed dummy not refused"
    );
    ensure!(
        call("ice", json!(["ens1f0"]))?["ok"]
            .as_array()
            .map(Vec::len)
            == Some(2),
        "up default-route NIC not refused"
    );
    ensure!(
        call("mlx5_core", json!([]))? == json!({"ok":[]}),
        "down spare NIC refused"
    );
    ensure!(
        call("mlx5_core", json!(["ens2f1"]))?["ok"]
            == json!(["interface ens2f1 carries the default route"]),
        "default route not refused"
    );
    Ok(())
}
