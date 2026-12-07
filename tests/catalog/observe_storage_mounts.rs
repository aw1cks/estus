use crate::catalog;
use anyhow::{Context, Result, ensure};
use serde_json::json;
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_VM and pinned Runner runtime"]
async fn observe_storage_mounts() -> Result<()> {
    let guest = catalog::Guest::start().await?;
    let result: Result<()> = async {
        let binding = guest.binding("observe_storage_mounts", json!({})).await?;
        binding.reject(json!({"unexpected":true})).await?;
        let envelope = binding.call(json!({})).await?;
        let value = catalog::projection(&envelope)?;
        let observed = guest.shell("findmnt -n -o FSTYPE /").await?;
        ensure!(observed.status.success(), "mount oracle failed");
        let root = value["mounts"]
            .as_array()
            .and_then(|a| a.iter().find(|m| m["mount"] == "/"))
            .ok_or_else(|| anyhow::anyhow!("missing root mount"))?;
        ensure!(
            root["fstype"] == String::from_utf8(observed.stdout)?.trim(),
            "root mount differs"
        );
        let root_fstype = root["fstype"].clone();
        let by_path = binding.call(json!({"path": "/"})).await?;
        let by_path = catalog::projection(&by_path)?;
        let by_path = by_path["mounts"].as_array().context("path mounts")?;
        ensure!(
            by_path.len() == 1 && by_path[0]["mount"] == "/",
            "path filter did not select the containing mount"
        );
        let by_type = binding.call(json!({"fstype": root_fstype})).await?;
        let by_type = catalog::projection(&by_type)?;
        let by_type = by_type["mounts"].as_array().context("fstype mounts")?;
        ensure!(
            !by_type.is_empty() && by_type.iter().all(|m| m["fstype"] == root_fstype),
            "fstype filter returned another type"
        );
        Ok(())
    }
    .await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}
