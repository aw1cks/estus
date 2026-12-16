use crate::catalog;
use crate::payload;
use anyhow::{Context, Result, ensure};
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_VM and pinned Runner runtime"]
async fn observe_kernel_module_parameters() -> Result<()> {
    let guest = catalog::Guest::start().await?;
    let result: Result<()> = async {
        let binding = guest
            .binding("observe_kernel_module_parameters", json!({}))
            .await?;
        binding
            .reject(json!({"name":"dummy","parameter":"../../etc/passwd"}))
            .await?;
        let envelope = binding.call(json!({"name":"estus_catalog"})).await?;
        let p = catalog::projection(&envelope)?;
        let oracle = guest
            .shell("cat /sys/module/estus_catalog/parameters/value")
            .await?;
        ensure!(oracle.status.success(), "parameter oracle failed");
        let parameter = &p["parameters"][0];
        ensure!(
            parameter["parameter"] == "value" && parameter["supported"] == true,
            "approved parameter absent"
        );
        ensure!(
            parameter["value"] == String::from_utf8(oracle.stdout)?.trim(),
            "current parameter mismatch"
        );
        ensure!(
            parameter["writable"] == true,
            "actual compatible parameter not writable"
        );
        let oracle = guest
            .shell("test ! -e /sys/module/dummy/parameters/numdummies")
            .await?;
        ensure!(
            oracle.status.success(),
            "dummy parameter unexpectedly exported by this kernel"
        );
        let absent = binding.call(json!({"name":"dummy"})).await?;
        let absent = catalog::projection(&absent)?;
        ensure!(
            absent["parameters"] == json!([]),
            "loaded module without exported parameters must return an empty set: {absent}"
        );
        Ok(())
    }
    .await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}

fn entry(name: &str, mode: u32, value: Option<&str>) -> serde_json::Value {
    json!([
        name,
        mode,
        value.map_or(serde_json::Value::Null, |v| payload::bytes(v.as_bytes()))
    ])
}

#[test]
fn parameter_records_keep_bool_negative_null_and_empty_values() -> Result<()> {
    let entries = json!([
        entry("rss_cpus", 0o100444, Some("(null)\n")),
        entry("auto_config_xps", 0o100644, Some("Y\n")),
        entry("num_vis", 0o100444, Some("-1\n")),
        entry("max_vfs", 0o100444, Some("\n")),
        entry("mcdi_logging_default", 0o100644, Some("N\n")),
        entry("secret", 0o100400, None),
    ]);
    let result = payload::call(
        "observe_kernel_module_parameters",
        "parse_parameters",
        json!([entries, []]),
    )?;
    let records = result["ok"].as_array().context("parser failed")?;
    let by_name = |n: &str| {
        records
            .iter()
            .find(|r| r["parameter"] == n)
            .cloned()
            .unwrap_or_default()
    };
    ensure!(
        records.len() == 6 && records[0]["parameter"] == "auto_config_xps",
        "not sorted by name: {result}"
    );
    ensure!(
        by_name("auto_config_xps")
            == json!({"parameter":"auto_config_xps","supported":true,"writable":true,"source":"sysfs","value":"Y"}),
        "bool"
    );
    ensure!(
        by_name("num_vis")["value"] == "-1" && by_name("num_vis")["writable"] == false,
        "negative int"
    );
    ensure!(
        by_name("rss_cpus")["value"] == "(null)" && by_name("max_vfs")["value"] == "",
        "null/empty value"
    );
    ensure!(
        by_name("secret").get("value").is_none(),
        "unreadable parameter invented a value"
    );
    Ok(())
}

#[test]
fn forty_nine_sfc_parameters_fit_the_projection_bound() -> Result<()> {
    let names = [
        "auto_config_xps",
        "disable_filter_tracking",
        "disable_recovery",
        "efx_allow_nvconfig_writes",
        "enable_vswitch",
        "interrupt_mode",
        "irq_adapt_enable",
        "irq_adapt_high_thresh",
        "irq_adapt_irqs",
        "irq_adapt_low_thresh",
        "irq_set_affinity",
        "link_down_on_reset",
        "link_mgmt",
        "lro",
        "lro_chain_max",
        "lro_idle_jiffies",
        "lro_loss_packets",
        "lro_slow_start_packets",
        "lro_table_size",
        "max_vfs",
        "mcdi_log_commands",
        "mcdi_logging_default",
        "monitor_hw_available",
        "monitor_interval_ms",
        "multicast_chaining",
        "napi_weight",
        "num_vis",
        "performance_profile",
        "phy_power_follows_link",
        "piobuf_size",
        "rss_cpus",
        "rss_numa_local",
        "rss_use_fixed_key",
        "rx_buf_page_sharing",
        "rx_copybreak",
        "rx_irq_mod_usec",
        "rx_recycle_ring_size",
        "rx_refill_threshold",
        "rx_ring",
        "separate_tx_channels",
        "tx_coalesce_doorbell",
        "tx_copybreak",
        "tx_irq_mod_usec",
        "tx_non_csum_queue",
        "tx_push_max_fill",
        "tx_ring",
        "underreport_skb_truesize",
        "vfs_vlan_restrict",
        "xdp_alloc_tx_resources",
    ];
    let entries: Vec<_> = names
        .iter()
        .map(|n| entry(n, 0o100644, Some("4294967295\n")))
        .collect();
    ensure!(entries.len() == 49);
    let result = payload::call(
        "observe_kernel_module_parameters",
        "parse_parameters",
        json!([entries, []]),
    )?;
    let encoded = serde_json::to_string(&result["ok"])?;
    ensure!(
        result["ok"].as_array().map(Vec::len) == Some(49),
        "records dropped"
    );
    // 8192 byte emit bound minus roughly 400 bytes of envelope; 6 JSON nodes per record fit max_items = 512.
    ensure!(
        encoded.len() < 8192 - 400 && 49 * 6 + 16 <= 512,
        "sfc parameter set outgrew the bound: {}",
        encoded.len()
    );
    Ok(())
}

#[test]
fn absent_module_is_an_error_not_an_empty_set() -> Result<()> {
    let result = payload::call(
        "observe_kernel_module_parameters",
        "collect",
        json!(["estus_no_such_module"]),
    )?;
    ensure!(
        result == json!({"error":"FileNotFoundError"}),
        "absent module not reported as not found: {result}"
    );
    Ok(())
}
