use crate::{catalog, payload};
use anyhow::{Context, Result, ensure};
use serde_json::json;

fn call(function: &str, args: serde_json::Value) -> Result<serde_json::Value> {
    payload::call("observe_nic_rss", function, args)?
        .get("ok")
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("{function} raised"))
}

#[test]
fn indirection_comes_from_the_netlink_table() -> Result<()> {
    ensure!(
        call(
            "table_from",
            json!([{"indir": [0, 1, 2, 3, 0, 1, 2, 3], "context": 0}])
        )? == json!([0, 1, 2, 3, 0, 1, 2, 3]),
        "decoded indir must pass through as queue numbers"
    );
    ensure!(
        call("table_from", json!([{"hfunc": 1}]))? == json!([]),
        "a device without a table has an empty indirection"
    );
    for bad in [
        json!({"indir": [70000]}),
        json!({"indir": [-1]}),
        json!({"indir": ["0"]}),
    ] {
        ensure!(
            payload::call("observe_nic_rss", "table_from", json!([bad.clone()]))?
                .get("error")
                .is_some(),
            "out-of-range queue {bad} must be refused"
        );
    }
    Ok(())
}

#[test]
fn hash_functions_use_the_kernel_string_set() -> Result<()> {
    let names = json!(["toeplitz", "xor", "crc32"]);
    ensure!(
        call("functions_from", json!([{"hfunc": 1}, names]))?
            == json!([
                {"name": "toeplitz", "enabled": true},
                {"name": "xor", "enabled": false},
                {"name": "crc32", "enabled": false}
            ]),
        "bit N of hfunc enables string N"
    );
    ensure!(
        call(
            "functions_from",
            json!([{"hfunc": 0b110}, ["toeplitz", "xor", "crc32"]])
        )?[2]
            == json!({"name": "crc32", "enabled": true}),
        "several functions can be enabled"
    );
    ensure!(
        call("functions_from", json!([{"hfunc": 0b100}, []]))?
            == json!([
                {"name": "hfunc0", "enabled": false},
                {"name": "hfunc1", "enabled": false},
                {"name": "hfunc2", "enabled": true}
            ]),
        "unnamed bits keep a stable placeholder name"
    );
    ensure!(
        call("functions_from", json!([{}, ["toeplitz"]]))? == json!([]),
        "no hfunc attribute means no hash functions"
    );
    Ok(())
}

#[test]
fn fallback_text_never_carries_the_hash_key() -> Result<()> {
    let text = "RX flow hash indirection table for eth0 with 2 RX ring(s):\n    0:      0     1\n\
RSS hash key:\n3d:ae:5b:7f:00:11:22:33:44:55:66:77:88:99:aa:bb\n8d:00:11:22\n\
RSS hash function:\n    toeplitz: on\n    xor: off\n";
    let redacted = call("redact_key", json!([text]))?;
    let redacted = redacted.as_str().context("redacted text")?;
    ensure!(
        !redacted.contains("RSS hash key")
            && !redacted.contains("3d:ae")
            && !redacted.contains("8d:00"),
        "the key must be removed: {redacted}"
    );
    ensure!(
        redacted.contains("RSS hash function:")
            && redacted.contains("toeplitz: on")
            && redacted.contains("0:      0     1"),
        "everything else stays verbatim: {redacted}"
    );
    Ok(())
}

#[test]
fn pages_cover_the_whole_table() -> Result<()> {
    let table: Vec<u64> = (0..512).map(|n| n % 8).collect();
    let base = json!({"interface": "eth0", "supported": true, "structured": true});
    let first = call("page_rss", json!([base, table, 0]))?;
    ensure!(
        first["indirection_size"] == 512
            && first["queue_entries"] == json!([64, 64, 64, 64, 64, 64, 64, 64]),
        "summary covers the whole table: {first}"
    );
    ensure!(
        first["truncated"] == true,
        "512 entries do not fit one page"
    );
    let next = first["next_offset"].as_u64().context("next_offset")?;
    ensure!(
        first["indirection"].as_array().map(Vec::len) == Some(next as usize),
        "next_offset follows the page"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_VM and pinned Runner runtime"]
async fn observe_nic_rss() -> Result<()> {
    let guest = catalog::Guest::start().await?;
    let result: Result<()> = async {
        let binding = guest.binding("observe_nic_rss", json!({})).await?;
        binding.reject(json!({"unexpected":true})).await?;
        binding.reject(json!({"interface":"bad;selector"})).await?;
        let mut indirection = Vec::new();
        let mut offset = 0;
        let value = loop {
            let envelope = binding
                .call(json!({"interface":"eth0","offset":offset}))
                .await?;
            let value = catalog::projection(&envelope)?.clone();
            ensure!(
                value["structured"].is_boolean(),
                "structured must say whether the answer is parsed"
            );
            if value["structured"] == false {
                // No structured RSS access in this kernel: the raw `ethtool -x` text,
                // without the key.
                ensure!(
                    value["text"]
                        .as_str()
                        .is_some_and(|t| !t.contains("RSS hash key")),
                    "fallback text must not carry the hash key"
                );
                return Ok(());
            }
            indirection.extend(
                value["indirection"]
                    .as_array()
                    .context("indirection")?
                    .iter()
                    .cloned(),
            );
            match value.get("next_offset") {
                Some(next) => offset = next.as_u64().context("next_offset")?,
                None => break value,
            }
        };
        let observed = guest.shell("ethtool -x eth0").await?;
        ensure!(
            observed.status.success(),
            "positive RSS capability required"
        );
        let text = String::from_utf8(observed.stdout)?;
        let expected: Vec<u64> = text
            .lines()
            .filter_map(|l| l.trim().split_once(':'))
            .filter(|(k, _)| k.parse::<usize>().is_ok())
            .flat_map(|(_, v)| v.split_whitespace().filter_map(|c| c.parse::<u64>().ok()))
            .collect();
        ensure!(
            !expected.is_empty() && json!(indirection) == json!(expected),
            "RSS indirection differs"
        );
        ensure!(
            value["indirection_size"] == json!(expected.len()),
            "RSS indirection size differs"
        );
        ensure!(value.get("hash_key").is_none(), "hash key must not leak");
        Ok(())
    }
    .await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}
