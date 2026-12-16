use crate::catalog;
use crate::payload;
use anyhow::{Context, Result, ensure};
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_VM and pinned Runner runtime"]
async fn preview_kernel_module_load() -> Result<()> {
    let guest = catalog::Guest::start().await?;
    let result: Result<()> = async {
        let binding = guest.binding("preview_kernel_module_load", json!({})).await?;
        binding.reject(json!({"name":"dummy","flags":"--force"})).await?;
        let remove = guest.shell("set -eu; /usr/bin/ip link delete catalog0; /usr/bin/modprobe --remove dummy; test ! -d /sys/module/dummy").await?;
        ensure!(remove.status.success(), "dummy unload preparation failed");
        let envelope = binding.call(json!({"name":"dummy"})).await?;
        let p = catalog::projection(&envelope)?;
        ensure!(p["permission_granted"] == false && p["loaded"] == false, "preview grants authority or inserts module");
        let path = guest.shell("/usr/bin/modinfo -F filename dummy").await?;
        ensure!(path.status.success(), "installed module oracle failed");
        let path = String::from_utf8(path.stdout)?.trim().to_owned();
        ensure!(p["plan"].as_array().context("missing plan")?.iter().any(|v| v.as_str().is_some_and(|s| s.contains(&path))), "plan lacks installed dummy insertion");
        let still_absent = guest.shell("test ! -d /sys/module/dummy").await?;
        ensure!(still_absent.status.success(), "dry run inserted module");
        Ok(())
    }.await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}

#[test]
fn plan_parser_surfaces_distro_prepended_options_in_order_for_compressed_modules() -> Result<()> {
    for (line, options) in [
        (
            "insmod /lib/modules/6.18.37-local.19.d6fb046abe18/kernel/drivers/net/dummy.ko.zst numdummies=0 numdummies=1",
            json!(["numdummies=0", "numdummies=1"]),
        ),
        (
            "insmod /lib/modules/5.14.0-611.55.1.el9_7.x86_64/kernel/drivers/net/dummy.ko.xz numdummies=0 numdummies=1",
            json!(["numdummies=0", "numdummies=1"]),
        ),
        (
            "insmod /lib/modules/5.14.0/kernel/drivers/net/dummy.ko numdummies=0",
            json!(["numdummies=0"]),
        ),
        (
            "insmod /lib/modules/5.14.0/kernel/drivers/net/dummy.ko.xz ",
            json!([]),
        ),
    ] {
        let result = payload::call(
            "preview_kernel_module_load",
            "parse_plan",
            json!([format!("{line}\n"), "dummy"]),
        )?;
        ensure!(
            result["ok"]["effective_options"] == options && result["ok"]["plan"] == json!([line]),
            "{line}: {result}"
        );
    }
    Ok(())
}

#[test]
fn plan_parser_only_takes_options_from_the_requested_module() -> Result<()> {
    let text = "insmod /lib/modules/5.14.0/kernel/lib/helper.ko.xz helper=1\ninsmod /lib/modules/5.14.0/kernel/drivers/net/dummy.ko.xz numdummies=0\n";
    let result = payload::call(
        "preview_kernel_module_load",
        "parse_plan",
        json!([text, "dummy"]),
    )?;
    ensure!(
        result["ok"]["effective_options"] == json!(["numdummies=0"])
            && result["ok"]["plan"].as_array().map(Vec::len) == Some(2),
        "{result}"
    );
    let other = payload::call(
        "preview_kernel_module_load",
        "parse_plan",
        json!([text, "estus_catalog"]),
    )?;
    ensure!(other["ok"]["effective_options"] == json!([]), "{other}");
    Ok(())
}
