use crate::{catalog, payload};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

fn parsed(function: &str, args: Value) -> Result<Value> {
    let result = payload::call("observe_packages", function, args)?;
    result
        .get("ok")
        .cloned()
        .with_context(|| format!("observe_packages.{function}: {result}"))
}

/// Shaped like the host-01 rpm inventory (`%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}`).
fn inventory(count: usize, version_padding: usize) -> Vec<Value> {
    (0..count)
        .map(|i| {
            json!({
                "name": format!("perl-Module-{i:04}"),
                "version": format!("{}5.1.8-9.el9_{i}", "1.".repeat(version_padding)),
                "architecture": if i % 7 == 0 { "noarch" } else { "x86_64" },
                "source": "rpm",
            })
        })
        .collect()
}

fn walk(packages: &[Value], limit: u64) -> Result<(Vec<Value>, Vec<Value>)> {
    let (mut seen, mut pages, mut offset) = (Vec::new(), Vec::new(), 0_u64);
    loop {
        let page = parsed("page_packages", json!(["rpm", packages, offset, limit]))?;
        ensure!(
            page["offset"] == offset && page["total"] == packages.len(),
            "page header"
        );
        ensure!(
            serde_json::to_vec(&page)?.len() <= 16384,
            "page exceeds 16 KiB"
        );
        let count = page["packages"].as_array().context("packages")?.len() as u64;
        seen.extend(
            page["packages"]
                .as_array()
                .context("packages")?
                .iter()
                .cloned(),
        );
        let more = page.get("next_offset").cloned();
        ensure!(
            page["truncated"] == json!(more.is_some()),
            "truncated must mirror next_offset"
        );
        pages.push(page);
        match more {
            Some(next) => {
                let next = next.as_u64().context("next_offset")?;
                ensure!(next == offset + count, "next_offset not contiguous");
                offset = next;
            }
            None => return Ok((seen, pages)),
        }
    }
}

#[test]
fn package_pages_fill_the_16_kib_bound_and_chain_by_next_offset() -> Result<()> {
    // 961 packages, as on host-01: ~95 bytes each, so a page holds far more than the old 50.
    let packages = inventory(961, 0);
    let (seen, pages) = walk(&packages, 256)?;
    ensure!(
        seen == packages,
        "pages lost, repeated or reordered packages"
    );
    ensure!(pages.len() < 10, "pages not filled: {}", pages.len());
    let first = serde_json::to_vec(&pages[0])?.len();
    ensure!(
        first > 12 * 1024 && first <= 16384,
        "first page not filled to the bound: {first}"
    );
    ensure!(
        pages[0]["packages"].as_array().unwrap().len() < 256,
        "byte bound must bind before limit"
    );
    Ok(())
}

#[test]
fn package_limit_is_an_upper_bound_and_wide_versions_shrink_pages() -> Result<()> {
    let packages = inventory(40, 0);
    let page = parsed("page_packages", json!(["rpm", packages, 5, 10]))?;
    ensure!(page["packages"].as_array().unwrap().len() == 10 && page["next_offset"] == 15);
    let tail = parsed("page_packages", json!(["rpm", packages, 35, 10]))?;
    ensure!(
        tail["packages"].as_array().unwrap().len() == 5
            && tail.get("next_offset").is_none()
            && tail["truncated"] == false
    );
    let past = parsed("page_packages", json!(["rpm", packages, 40, 10]))?;
    ensure!(past["packages"] == json!([]) && past.get("next_offset").is_none());
    // 120-character versions: bytes bind long before the 256-item limit, and paging still covers everything.
    let wide = inventory(300, 60);
    let (seen, pages) = walk(&wide, 256)?;
    ensure!(seen == wide && pages.len() > 2);
    let mut huge = inventory(2, 0);
    huge[0]["name"] = json!("n".repeat(20000));
    let refused = payload::call(
        "observe_packages",
        "page_packages",
        json!(["rpm", huge, 0, 10]),
    )?;
    ensure!(
        refused == json!({"error": "ValueError"}),
        "an entry that cannot fit must fail, not stall: {refused}"
    );
    Ok(())
}

#[test]
fn rpm_query_lines_parse_including_unsigned_key_packages() -> Result<()> {
    let raw = "bash\t5.1.8-9.el9\tx86_64\tbash-5.1.8-9.el9.src.rpm\ngpg-pubkey\t8483c65d-5ccc5b19\t(none)\t(none)\ntzdata\t2025b-1.el9\tnoarch\ttzdata-2025b-1.el9.src.rpm\n";
    let packages = parsed("parse_packages", json!(["rpm", raw]))?;
    ensure!(
        packages[1]
            == json!({"name":"gpg-pubkey","version":"8483c65d-5ccc5b19","architecture":"(none)","source":"rpm"})
    );
    ensure!(packages.as_array().unwrap().len() == 3 && packages[2]["architecture"] == "noarch");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_VM with signed apt state and pinned Runner runtime"]
async fn observe_packages() -> Result<()> {
    let guest = catalog::Guest::start_packages().await?;
    let result: Result<()> = async {
        let binding = guest.binding("observe_packages", json!({})).await?;
        binding.reject(json!({"unexpected": true})).await?;
        let sources=guest.shell("cat /etc/apt/sources.list /etc/apt/sources.list.d/*.list").await?;
        ensure!(sources.status.success(), "source oracle failed");
        let sources=String::from_utf8(sources.stdout)?;
        ensure!(sources.lines().filter(|line| !line.trim().is_empty()).all(|line| line.starts_with("deb [signed-by=/usr/share/keyrings/estus-catalog.gpg] file:/opt/estus-catalog/repo-")), "nonlocal or unreviewed source");
        binding.reject(json!({"offset":0,"limit":257})).await?;
        let reply=binding.call(json!({"offset":0,"limit":16})).await?;
        let value=catalog::projection(&reply)?;
        let packages=value["packages"].as_array().context("package array")?;
        ensure!(packages.iter().any(|p| p["name"]=="estus-catalog-base" && p["version"]=="1.0" && p["source"]=="apt"), "missing maintained baseline facts");
        ensure!(value["total"]==1 && value["truncated"]==false, "inventory coverage inaccurate");
        let empty=binding.call(json!({"offset":1,"limit":1})).await?;
        ensure!(catalog::projection(&empty)?["packages"].as_array().context("empty page")?.is_empty(), "pagination repeated package");
        let state=guest.shell("dpkg-query -W -f='${Version}' estus-catalog-base; test ! -e /var/lib/apt/periodic/update-success-stamp").await?;
        ensure!(state.status.success() && state.stdout==b"1.0", "inventory changed baseline/cache");
        Ok(())
    }.await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}
