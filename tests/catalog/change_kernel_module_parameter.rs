use crate::catalog;
use crate::payload;
use anyhow::{Result, ensure};
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_VM"]
async fn change_kernel_module_parameter() -> Result<()> {
    let guest = catalog::Guest::start().await?;
    let result: Result<()> = async {
        let binding = guest.binding("change_kernel_module_parameter", json!({})).await?;
        for invalid in [json!({"name":"dummy","parameter":"numdummies","value":1}),json!({"name":"estus_catalog","parameter":"value","value":1025}),json!({"name":"estus_catalog","parameter":"../value","value":9})] {
            binding.reject(invalid).await?;
        }
        let before = guest.shell("cat /sys/module/estus_catalog/parameters/value").await?;
        ensure!(before.status.success() && String::from_utf8(before.stdout)?.trim() == "7", "positive compatible parameter fixture absent");
        let envelope = binding.call(json!({"name":"estus_catalog","parameter":"value","value":9})).await?;
        let p = catalog::projection(&envelope)?;
        ensure!(p["outcome"] == "verified" && p["previous_value"] == "7" && p["observed_value"] == "9" && p["postcondition_verified"] == true, "parameter write/readback not verified");
        ensure!(envelope["data"]["changed"] == true, "actual parameter mutation not reported");
        let after = guest.shell("cat /sys/module/estus_catalog/parameters/value").await?;
        ensure!(after.status.success() && String::from_utf8(after.stdout)?.trim() == "9", "positive real sysfs effect absent");
        let repeated = binding.call(json!({"name":"estus_catalog","parameter":"value","value":9})).await?;
        let p = catalog::projection(&repeated)?;
        ensure!(p["outcome"] == "verified" && p["previous_value"] == "9"
            && p["observed_value"] == "9" && p["postcondition_verified"] == true
            && repeated["data"]["changed"] == true,
            "same-value parameter write was silently converted into a no-op: {repeated}");
        let repeated_state = guest.shell("cat /sys/module/estus_catalog/parameters/value").await?;
        ensure!(repeated_state.status.success() && String::from_utf8(repeated_state.stdout)?.trim() == "9",
            "independent same-value write readback disagrees");
        let remove = guest.shell("set -eu; /usr/bin/modprobe --remove estus_catalog; test ! -d /sys/module/estus_catalog; test ! -e /sys/module/estus_catalog/parameters/value").await?;
        ensure!(remove.status.success(), "parameter capability was not independently proven absent before no-write call");
        let envelope = binding.call(json!({"name":"estus_catalog","parameter":"value","value":10})).await?;
        let p = catalog::projection(&envelope)?;
        ensure!(p["outcome"] == "unsupported" && p["postcondition_verified"] == false, "absent parameter not explicitly unsupported");
        ensure!(envelope["data"]["changed"] == false, "unsupported no-write branch falsely reported a change");
        let absent = guest.shell("test ! -d /sys/module/estus_catalog && test ! -e /sys/module/estus_catalog/parameters/value").await?;
        ensure!(absent.status.success(), "unsupported parameter setter mutated module state");
        Ok(())
    }.await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}

#[test]
fn readback_normalizes_kernel_boolean_and_integer_forms() -> Result<()> {
    for (text, expected) in [
        ("Y\n", json!(1)),
        ("y", json!(1)),
        ("N\n", json!(0)),
        ("n", json!(0)),
        ("1", json!(1)),
        ("0\n", json!(0)),
        ("9\n", json!(9)),
        ("-1\n", json!(-1)),
        ("(null)", json!(null)),
        ("", json!(null)),
    ] {
        let result = payload::call(
            "change_kernel_module_parameter",
            "parse_readback",
            json!([text]),
        )?;
        ensure!(result == json!({"ok":expected}), "{text:?}: {result}");
    }
    Ok(())
}

#[test]
fn absent_parameter_file_is_reported_without_creating_it() -> Result<()> {
    let result = payload::call(
        "change_kernel_module_parameter",
        "parameter_state",
        json!(["/sys/module/estus_no_such_module/parameters/value"]),
    )?;
    ensure!(result == json!({"ok":[false,false,null]}), "{result}");
    Ok(())
}
