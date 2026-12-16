use crate::payload;

use crate::catalog;
use anyhow::{Context, Result, ensure};
use serde_json::json;

async fn raid(client: &crate::support::Client) -> Result<serde_json::Value> {
    client
        .call(
            "observe_storage_raid",
            json!({
                "host":"plain", "inputs":{"device":"/dev/md0"}, "timeout_secs":30
            }),
        )
        .await
}

async fn capture_md(guest: &catalog::Guest, phase: &str) -> Result<()> {
    let capture = guest.shell("/usr/bin/python3 - <<'PY'\nimport json, pathlib\nbase = pathlib.Path('/sys/class/block/md0/md')\ndef read(path):\n    with path.open('rb') as source:\n        data = source.read(257)\n    if len(data) > 256:\n        raise ValueError('capture attribute too large')\n    return data.decode('ascii').strip()\nsnapshot = {key: read(base / key) for key in ('level', 'raid_disks', 'degraded', 'array_state', 'sync_action')}\nsnapshot['members'] = []\nfor device in ('vdb', 'vdc'):\n    member = base / ('dev-' + device)\n    if member.is_dir():\n        snapshot['members'].append(dict(device=device, **{key: read(member / key) for key in ('state', 'slot', 'errors')}))\nprint(json.dumps(snapshot, sort_keys=True))\nPY").await?;
    ensure!(
        capture.status.success() && capture.stdout.len() <= 4096,
        "bounded MD capture failed"
    );
    eprintln!(
        "MD_{phase}_CAPTURE={}",
        String::from_utf8(capture.stdout)?.trim()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_LAB_VM"]
async fn observe_storage_raid() -> Result<()> {
    let guest = catalog::Guest::start_lab().await?;
    let result: Result<()> = async {
        let prepared = guest.shell(
            "/usr/bin/mdadm --create /dev/md0 --metadata=1.2 --level=1 --raid-devices=2 --run /dev/vdb /dev/vdc && /usr/bin/python3 - <<'PY'\nimport time\nfor _ in range(200):\n    if open('/sys/class/block/md0/md/sync_action').read().strip() == 'idle' and open('/sys/class/block/md0/md/degraded').read().strip() == '0':\n        break\n    time.sleep(0.1)\nelse:\n    raise RuntimeError('real RAID1 did not finish initial synchronization')\nPY",
        ).await?;
        ensure!(prepared.status.success(), "MD preparation: {}", String::from_utf8_lossy(&prepared.stderr));
        let ordinary = guest.ordinary("/usr/bin/id -u; cat /sys/class/block/md0/md/degraded; test ! -r /dev/vdb && test ! -r /dev/vdc").await?;
        ensure!(ordinary.status.success() && ordinary.stdout == b"1000\n0\n", "MD observation must not require raw-device/root authority");
        let binding = guest.binding("observe_storage_raid", json!({})).await?;
        binding.reject(json!({"device":"/dev/md0", "repair":true})).await?;
        let client = crate::support::Client::start(&binding.config).await?;
        let observations: Result<()> = async {
        let hidden = guest.shell("mv /usr/bin/mdadm /run/estus-storage-mdadm").await?;
        ensure!(hidden.status.success(), "MD observer prerequisite fixture failed");
        let healthy = raid(&client).await;
        let restored = guest.shell("mv /run/estus-storage-mdadm /usr/bin/mdadm").await?;
        ensure!(restored.status.success(), "MD setup utility restoration failed");
        let healthy = healthy?;
        ensure!(healthy["data"]["changed"] == false, "read-only MD observation claimed a mutation");
        let p = catalog::projection(&healthy).context("healthy RAID projection")?;
        ensure!(p["degraded_members"] == 0 && p["raid_disks"] == 2 && p["sync_action"] == "idle", "healthy MD state: {p}");
        let members = p["members"].as_array().context("healthy members")?;
        ensure!(members.len() == 2, "missing real RAID members");
        for device in ["/dev/vdb", "/dev/vdc"] {
            let member = members.iter().find(|m| m["device"] == device).context("missing selected member")?;
            ensure!(member["states"].as_array().context("member states")?.iter().any(|s| s == "in_sync"), "member not in sync");
        }
        let oracle = guest.shell("/usr/bin/mdadm --detail --test /dev/md0 && cat /proc/mdstat").await?;
        ensure!(oracle.status.success() && String::from_utf8_lossy(&oracle.stdout).contains("[UU]"), "independent healthy RAID oracle failed");
        capture_md(&guest, "HEALTHY").await?;
        eprintln!("MD_HEALTHY_PROJECTION={p}");
        let failed = guest.shell("/usr/bin/mdadm /dev/md0 --fail /dev/vdc").await?;
        ensure!(failed.status.success(), "MD member failure preparation failed");
        let degraded = raid(&client).await?;
        ensure!(degraded["data"]["changed"] == false, "changed observation was mistaken for a mutation");
        let p = catalog::projection(&degraded).context("degraded RAID projection")?;
        ensure!(p["degraded_members"] == 1, "degraded member count: {p}");
        capture_md(&guest, "DEGRADED").await?;
        eprintln!("MD_DEGRADED_PROJECTION={p}");
        let failed_member = p["members"].as_array().context("degraded members")?.iter().find(|m| m["device"] == "/dev/vdc").context("failed member missing")?;
        ensure!(failed_member["states"].as_array().context("failed states")?.iter().any(|s| s == "faulty"), "kernel failed member not reported");
        let oracle = guest.shell("/usr/bin/mdadm --detail --test /dev/md0; code=$?; test \"$code\" = 1 && cat /proc/mdstat").await?;
        let status = String::from_utf8_lossy(&oracle.stdout);
        ensure!(oracle.status.success() && (status.contains("[U_]") || status.contains("[_U]")), "independent degraded RAID oracle failed");
        let stopped = guest.shell("/usr/bin/mdadm --stop /dev/md0 && test ! -d /sys/class/block/md0/md").await?;
        ensure!(stopped.status.success(), "independent MD stop failed");
        let absent = raid(&client).await?;
        ensure!(absent["error"]["code"] == "payload_failed"
            && absent["error"]["remote_state_unknown"] == false
            && absent["data"]["complete"] == true
            && absent["data"]["changed"].is_null()
            && absent["data"]["projection"]["status"] == "unavailable",
            "absent array became cached/successful observation: {absent}");
        let still_absent = guest.ordinary("test ! -d /sys/class/block/md0/md && /usr/bin/id -u").await?;
        ensure!(still_absent.status.success() && still_absent.stdout == b"1000\n",
            "observer assembled the absent array or lost ordinary access");
        Ok(())
        }.await;
        let stopped = client.stop().await;
        stopped?;
        observations
    }.await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}

#[test]
fn captured_md_states_use_the_production_parser() -> Result<()> {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/catalog/captures/storage_raid_status");
    for phase in ["healthy", "degraded"] {
        let mut snapshot: serde_json::Value =
            serde_json::from_slice(&std::fs::read(fixtures.join(format!("{phase}.json")))?)?;
        let level = snapshot["level"].as_str().context("captured MD level")?;
        let attribute = payload::call(
            "observe_storage_raid",
            "parse_attribute",
            json!([payload::bytes(level.as_bytes())]),
        )?;
        snapshot["level"] = attribute
            .get("ok")
            .context("captured MD attribute failed")?
            .clone();
        let result = payload::call(
            "observe_storage_raid",
            "parse_md_snapshot",
            json!([snapshot]),
        )?;
        let actual = result.get("ok").context("captured MD parser failed")?;
        let expected: serde_json::Value = serde_json::from_slice(&std::fs::read(
            fixtures.join(format!("{phase}.expected.json")),
        )?)?;
        ensure!(
            actual == &expected,
            "{phase} captured MD state changed: {actual}"
        );
    }
    Ok(())
}

const HOST_08_MDSTAT: &str = "Personalities : [raid1] \nmd125 : active raid1 nvme0n1p2[1] nvme1n1p2[0]\n      1048512 blocks super 1.0 [2/2] [UU]\n      bitmap: 0/1 pages [0KB], 65536KB chunk\n\nmd0 : active raid1 nvme2n1[0] nvme3n1[1]\n      15002789184 blocks super 1.2 [2/2] [UU]\n      bitmap: 0/112 pages [0KB], 65536KB chunk\n\nmd126 : active raid1 nvme0n1p4[1] nvme1n1p4[0]\n      1560582144 blocks super 1.2 [2/2] [UU]\n      bitmap: 1/12 pages [4KB], 65536KB chunk\n\nmd127 : active raid1 nvme0n1p1[1] nvme1n1p1[0]\n      1046528 blocks super 1.2 [2/2] [UU]\n      bitmap: 0/1 pages [0KB], 65536KB chunk\n\nunused devices: <none>\n";

#[test]
fn real_mdstat_names_every_array_with_its_superblock_and_empty_names_none() -> Result<()> {
    let parsed = payload::call(
        "observe_storage_raid",
        "parse_mdstat",
        json!([HOST_08_MDSTAT]),
    )?;
    ensure!(
        parsed["ok"] == json!({"md125":"1.0","md0":"1.2","md126":"1.2","md127":"1.2"}),
        "host-08 mdstat: {parsed}"
    );
    let empty = payload::call(
        "observe_storage_raid",
        "parse_mdstat",
        json!(["Personalities : \nunused devices: <none>\n"]),
    )?;
    ensure!(empty["ok"] == json!({}), "empty mdstat: {empty}");
    let duplicate = payload::call(
        "observe_storage_raid",
        "parse_mdstat",
        json!(["md0 : active raid1 a[0]\nmd0 : active raid1 b[0]\n"]),
    )?;
    ensure!(
        duplicate["error"] == "ValueError",
        "duplicate array accepted"
    );
    Ok(())
}

#[test]
fn real_nvme_partition_members_with_reversed_slots_and_active_state_parse() -> Result<()> {
    // host-08 md126 (partition members, slot 1 enumerated before slot 0, array_state
    // `active`) and md0 (whole-disk members).
    let md126 = json!({
        "level": "raid1", "raid_disks": "2", "degraded": "0", "array_state": "active",
        "sync_action": "idle",
        "members": [
            {"device": "nvme0n1p4", "state": "in_sync", "errors": "0", "slot": "1"},
            {"device": "nvme1n1p4", "state": "in_sync", "errors": "0", "slot": "0"}
        ]
    });
    let parsed = payload::call("observe_storage_raid", "parse_md_snapshot", json!([md126]))?;
    let ok = parsed.get("ok").context("md126 snapshot rejected")?;
    ensure!(
        ok["array_state"] == "active" && ok["degraded_members"] == 0,
        "md126: {ok}"
    );
    ensure!(
        ok["members"][0]["device"] == "/dev/nvme0n1p4"
            && ok["members"][0]["slot"] == "1"
            && ok["members"][1]["device"] == "/dev/nvme1n1p4"
            && ok["members"][1]["slot"] == "0",
        "slots must come from each member, not enumeration order: {ok}"
    );
    let md0 = json!({
        "level": "raid1", "raid_disks": "2", "degraded": "0", "array_state": "clean",
        "sync_action": "idle",
        "members": [
            {"device": "nvme3n1", "state": "in_sync", "errors": "0", "slot": "1"},
            {"device": "nvme2n1", "state": "in_sync", "errors": "0", "slot": "0"}
        ]
    });
    let parsed = payload::call("observe_storage_raid", "parse_md_snapshot", json!([md0]))?;
    let ok = parsed.get("ok").context("md0 snapshot rejected")?;
    ensure!(
        ok["members"][0]["device"] == "/dev/nvme2n1",
        "members sorted by device: {ok}"
    );
    Ok(())
}
