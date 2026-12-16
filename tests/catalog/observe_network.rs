use crate::{catalog, payload};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

#[test]
fn network_pages_fill_16_kib_and_chain_by_next_offset() -> Result<()> {
    // Real `ip -j link` shape from host-01 (dummy0); a k8s node can carry hundreds of veths.
    let links: Vec<Value> = (0..300)
        .map(|i| json!({"interface": format!("veth{i:04}"), "index": i + 2, "mtu": 1500, "state": "UP", "flags": ["BROADCAST","MULTICAST","UP","LOWER_UP"], "address": format!("aa:bb:cc:00:{:02x}:{:02x}", i / 256, i % 256), "kind": "veth", "master": "cni0"}))
        .collect();
    let (mut seen, mut offset, mut pages) = (Vec::new(), 0_u64, 0);
    loop {
        let result = payload::call(
            "observe_network",
            "page_entries",
            json!(["links", "links", links, offset, 256, "approved_interfaces"]),
        )?;
        let page = result
            .get("ok")
            .with_context(|| format!("page_entries: {result}"))?;
        ensure!(
            serde_json::to_vec(page)?.len() <= 16384,
            "page exceeds 16 KiB"
        );
        let block = &page["links"];
        ensure!(
            page["aspect"] == "links"
                && block["scope"] == "approved_interfaces"
                && block["total"] == 300
                && block["offset"] == offset
        );
        seen.extend(
            block["entries"]
                .as_array()
                .context("entries")?
                .iter()
                .cloned(),
        );
        pages += 1;
        match block.get("next_offset") {
            Some(next) => {
                ensure!(
                    block["truncated"] == true && next.as_u64() == Some(seen.len() as u64),
                    "next_offset not contiguous"
                );
                offset = next.as_u64().unwrap();
            }
            None => {
                ensure!(block["truncated"] == false);
                break;
            }
        }
    }
    ensure!(seen == links, "pages lost, repeated or reordered links");
    ensure!(
        pages > 1 && pages < 6,
        "pages not filled to 16 KiB: {pages}"
    );
    Ok(())
}

#[test]
fn network_limit_bounds_items_and_small_inventories_fit_one_page() -> Result<()> {
    let neighbors: Vec<Value> = (0..3)
        .map(|i| json!({"destination": format!("192.0.2.{}", i + 1), "interface": "ens2f0np0", "address": "aa:bb:cc:00:00:01", "state": ["REACHABLE"]}))
        .collect();
    let page = payload::call(
        "observe_network",
        "page_entries",
        json!([
            "neighbors",
            "neighbors",
            neighbors,
            0,
            2,
            "approved_interfaces"
        ]),
    )?;
    let block = &page["ok"]["neighbors"];
    ensure!(
        block["entries"].as_array().map(Vec::len) == Some(2)
            && block["next_offset"] == 2
            && block["truncated"] == true
    );
    let page = payload::call(
        "observe_network",
        "page_entries",
        json!([
            "neighbors",
            "neighbors",
            neighbors,
            0,
            256,
            "approved_interfaces"
        ]),
    )?;
    let block = &page["ok"]["neighbors"];
    ensure!(
        block["entries"].as_array().map(Vec::len) == Some(3)
            && block.get("next_offset").is_none()
            && block["truncated"] == false
    );
    for bad in [
        json!([neighbors, 4096, 2]),
        json!([neighbors, 0, 257]),
        json!([neighbors, -1, 2]),
    ] {
        let mut args = vec![json!("neighbors"), json!("neighbors")];
        args.extend(bad.as_array().unwrap().iter().cloned());
        args.push(json!("approved_interfaces"));
        let result = payload::call("observe_network", "page_entries", Value::Array(args))?;
        ensure!(result == json!({"error": "ValueError"}), "{result}");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_VM and pinned Runner runtime"]
async fn observe_network_aspects() -> Result<()> {
    let guest = catalog::Guest::start().await?;
    let result: Result<()> = async {
        let binding = guest.binding("observe_network", json!({})).await?;
        binding.reject(json!({"aspect": "unexpected"})).await?;
        binding
            .reject(json!({"aspect": "links", "interface": "eth99"}))
            .await?;
        // Counters describe one interface, so the stats aspect cannot default it.
        binding.reject(json!({"aspect": "stats"})).await?;

        let envelope = binding
            .call(json!({"aspect": "links", "interface": "catalog0"}))
            .await?;
        let value = catalog::projection(&envelope)?;
        ensure!(
            value["aspect"] == "links"
                && value["links"]["scope"] == "approved_interfaces"
                && value["links"]["entries"][0]["interface"] == "catalog0",
            "links aspect did not publish its block"
        );
        ensure!(
            value.get("addresses").is_none()
                && value.get("neighbors").is_none()
                && value.get("stats").is_none(),
            "links aspect leaked an unrelated block"
        );
        let mtu = guest.shell("cat /sys/class/net/catalog0/mtu").await?;
        ensure!(mtu.status.success(), "link oracle failed");
        ensure!(
            value["links"]["entries"][0]["mtu"]
                == String::from_utf8(mtu.stdout)?
                    .trim()
                    .parse::<serde_json::Value>()?,
            "mtu differs from the kernel oracle"
        );

        let envelope = binding
            .call(json!({"aspect": "addresses", "interface": "catalog0", "family": "inet"}))
            .await?;
        let value = catalog::projection(&envelope)?;
        ensure!(
            value["aspect"] == "addresses"
                && value["addresses"]["entries"]
                    .as_array()
                    .is_some_and(|entries| entries.iter().all(|entry| entry["family"] == "inet")),
            "addresses aspect published the wrong family"
        );

        let envelope = binding
            .call(json!({"aspect": "neighbors", "interface": "catalog0"}))
            .await?;
        let value = catalog::projection(&envelope)?;
        ensure!(
            value["aspect"] == "neighbors"
                && value["neighbors"]["entries"]
                    .as_array()
                    .is_some_and(|entries| entries
                        .iter()
                        .all(|entry| entry["interface"] == "catalog0")),
            "neighbors aspect published another interface"
        );

        let envelope = binding
            .call(json!({"aspect": "stats", "interface": "catalog0"}))
            .await?;
        let value = catalog::projection(&envelope)?;
        ensure!(
            value["aspect"] == "stats" && value["stats"]["interface"] == "catalog0",
            "stats aspect did not publish its block"
        );
        let counters = &value["stats"]["counters"];
        for key in ["rx_bytes", "tx_bytes", "rx_packets", "tx_packets"] {
            ensure!(
                counters[key].as_u64().is_some(),
                "counter {key} missing or negative"
            );
        }
        Ok(())
    }
    .await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}
