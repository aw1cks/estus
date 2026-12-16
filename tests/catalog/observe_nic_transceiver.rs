use crate::{catalog, payload};
use anyhow::{Result, ensure};
use serde_json::{Value, json};

// `ethtool -m <if> hex on` dumps captured on real EL9 servers (rows of all zero bytes are
// omitted here and rebuilt by `dump`). Serial numbers are the redacted placeholders.
const ICE_SFP_PLUS: &[(usize, &str)] = &[
    (0x000, "03 04 07 10 00 00 00 00 00 00 00 06 67 00 00 00"),
    (0x010, "08 03 00 1e 46 49 4e 49 53 41 52 20 43 4f 52 50"),
    (0x020, "2e 20 20 20 00 00 90 65 46 54 4c 58 38 35 37 34"),
    (0x030, "44 33 42 43 4c 20 20 20 41 20 20 20 03 52 00 4b"),
    (0x040, "00 1a 00 00 53 4e 58 30 30 30 35 20 20 20 20 20"),
    (0x050, "20 20 20 20 32 34 31 31 30 37 20 20 68 f0 05 c4"),
    (0x100, "4e 00 f3 00 49 00 f8 00 90 88 71 48 8c a0 75 30"),
    (0x110, "19 64 07 d0 18 6a 09 c4 27 10 09 d0 1f 07 0c 5a"),
    (0x120, "27 10 00 64 1f 07 00 9e 00 00 00 00 00 00 00 00"),
    (0x140, "00 00 00 00 3f 80 00 00 00 00 00 00 01 00 00 00"),
    (0x150, "01 00 00 00 01 00 00 00 01 00 00 00 00 00 00 85"),
    (0x160, "2d f9 84 08 0c 91 15 23 19 ff 00 00 00 00 30 00"),
    (0x170, "00 00 00 00 00 00 01 00 ff ff ff ff ff ff ff 01"),
];
const SFC_SFP_PLUS: &[(usize, &str)] = &[
    (0x000, "03 04 07 10 00 00 00 00 00 00 00 06 67 00 00 00"),
    (0x010, "08 03 00 1e 46 49 4e 49 53 41 52 20 43 4f 52 50"),
    (0x020, "2e 20 20 20 00 00 90 65 46 54 4c 58 38 35 37 34"),
    (0x030, "44 33 42 43 4c 20 20 20 41 20 20 20 03 52 00 4b"),
    (0x040, "00 1a 00 00 53 4e 58 30 30 30 33 20 20 20 20 20"),
    (0x050, "20 20 20 20 31 37 30 35 30 38 20 20 68 f0 05 c8"),
    (0x100, "4e 00 f3 00 49 00 f8 00 90 88 71 48 8c a0 75 30"),
    (0x110, "19 64 07 d0 18 6a 09 c4 27 10 09 d0 1f 07 0c 5a"),
    (0x120, "27 10 00 64 1f 07 00 9e 00 00 00 00 00 00 00 00"),
    (0x140, "00 00 00 00 3f 80 00 00 00 00 00 00 01 00 00 00"),
    (0x150, "01 00 00 00 01 00 00 00 01 00 00 00 00 00 00 85"),
    (0x160, "33 48 82 af 12 01 15 0f 14 2f 00 00 00 00 30 00"),
    (0x170, "00 00 00 00 00 00 00 00 ff ff ff ff ff ff ff 01"),
];
const CISCO_SFP_PLUS: &[(usize, &str)] = &[
    (0x000, "03 04 07 10 00 00 00 00 00 00 00 06 67 00 00 00"),
    (0x010, "08 03 00 1e 43 49 53 43 4f 2d 50 52 4f 4c 41 42"),
    (0x020, "53 20 20 20 00 00 00 00 53 46 50 2d 31 30 47 2d"),
    (0x030, "53 52 2d 43 20 20 20 20 44 32 20 20 03 52 00 50"),
    (0x040, "00 1a 00 00 53 4e 58 43 56 52 30 30 30 30 30 31"),
    (0x050, "20 20 20 20 32 36 30 35 30 32 20 20 68 f0 03 69"),
    (0x100, "55 00 f6 00 4b 00 fb 00 8c a0 75 30 88 b8 79 18"),
    (0x110, "1d 4c 01 f4 1b 58 03 e8 31 2d 07 cb 27 10 09 d0"),
    (0x120, "3d e9 01 f5 31 2d 02 76 ff ff ff ff ff ff ff ff"),
    (0x130, "ff ff ff ff ff ff ff ff 00 00 00 00 00 00 00 00"),
    (0x140, "00 00 00 00 3f 80 00 00 00 00 00 00 01 00 00 00"),
    (0x150, "01 00 00 00 01 00 00 00 01 00 00 00 00 00 00 d4"),
    (0x160, "2f bb 84 f9 0c b7 10 a5 14 ad ff ff ff ff 08 ff"),
];
const MLX5_QSFP28: &[(usize, &str)] = &[
    (0x000, "11 08 02 00 00 00 00 00 00 00 00 00 00 00 00 00"),
    (0x010, "00 00 00 00 00 00 30 02 00 00 80 dc 00 00 00 00"),
    (0x020, "00 00 1a ed 1b 1f 1b ed 1b 71 0e 82 0e 82 0e 82"),
    (0x030, "0e 82 1b cf 1b cf 1b cf 1b cf 00 00 00 00 00 00"),
    (0x080, "11 8c 0c 80 00 00 00 00 00 00 00 05 ff 00 00 23"),
    (0x090, "00 00 32 00 46 53 20 20 20 20 20 20 20 20 20 20"),
    (0x0a0, "20 20 20 20 1f 00 02 c9 51 53 46 50 2d 53 52 34"),
    (0x0b0, "2d 31 30 30 47 20 20 20 41 31 42 68 0b b8 46 8f"),
    (0x0c0, "02 07 f5 1e 53 4e 58 43 56 52 30 30 30 30 37 20"),
    (0x0d0, "20 20 20 20 32 35 30 38 32 38 20 20 0c 35 20 71"),
    (0x0e0, "35 33 35 46 4d 41 34 33 32 46 30 31 39 32 20 20"),
    (0x0f0, "00 00 00 00 00 00 00 00 00 00 01 00 0e 30 00 00"),
    (0x200, "4b 00 fb 00 46 00 00 00 00 00 00 00 00 00 00 00"),
    (0x210, "8d cc 74 04 87 5a 7a 76 00 00 00 00 00 00 00 00"),
    (0x230, "55 76 02 77 43 e2 04 eb 15 7c 03 e8 13 88 05 dc"),
    (0x240, "6b 96 03 90 55 76 05 a5 00 00 00 00 00 00 00 00"),
    (0x260, "a7 0f 00 00 00 00 00 00 00 00 00 00 00 00 00 00"),
    (0x270, "00 00 ff ff ff ff ff ff 00 00 00 00 00 00 00 00"),
];

/// The first `length` bytes of the EEPROM image `rows` describe (all other rows are zero), in
/// the layout the collector assembles: SFF-8472 A0h then the first half of A2h, or SFF-8636
/// lower page then upper page 00h.
fn dump(length: usize, rows: &[(usize, &str)]) -> Vec<u8> {
    let mut data = vec![0u8; length];
    for (offset, row) in rows.iter().filter(|(at, _)| *at < length) {
        for (index, byte) in row.split(' ').enumerate() {
            data[offset + index] = u8::from_str_radix(byte, 16).expect("hex byte");
        }
    }
    data
}

fn decode(data: &[u8]) -> Result<Value> {
    payload::call(
        "observe_nic_transceiver",
        "decode_module",
        json!([payload::bytes(data)]),
    )
}

fn approx(value: &Value, expected: f64, tolerance: f64) -> bool {
    value
        .as_f64()
        .is_some_and(|actual| (actual - expected).abs() <= tolerance)
}

fn approx_lanes(value: &Value, expected: &[f64], tolerance: f64) -> bool {
    value.as_array().is_some_and(|lanes| {
        lanes.len() == expected.len()
            && lanes
                .iter()
                .zip(expected)
                .all(|(lane, want)| approx(lane, *want, tolerance))
    })
}

/// The decoder must agree with plain-text `ethtool -m` captured from the same module. The two
/// captures are separate invocations, so live readings may drift by the given tolerances.
struct PlainText<'a> {
    vendor: &'a str,
    part: &'a str,
    serial: &'a str,
    date: &'a str,
    temperature: f64,
    voltage: f64,
    bias: &'a [f64],
    tx: &'a [f64],
    rx: &'a [f64],
}

fn agrees(decoded: &Value, text: &PlainText) -> bool {
    let (vendor, diagnostics) = (&decoded["vendor"], &decoded["diagnostics"]);
    vendor["name"] == text.vendor
        && vendor["part"] == text.part
        && vendor["serial"] == text.serial
        && vendor["date_code"] == text.date
        && approx(&diagnostics["temperature_c"], text.temperature, 0.1)
        && approx(&diagnostics["voltage_v"], text.voltage, 0.01)
        && approx_lanes(&diagnostics["tx_bias_ma"], text.bias, 0.02)
        && approx_lanes(&diagnostics["tx_power_mw"], text.tx, 0.005)
        && approx_lanes(&diagnostics["rx_power_mw"], text.rx, 0.005)
}

/// A hex dump, the decoded values it must give, and what `ethtool -m` printed.
type SfpCase = (&'static [(usize, &'static str)], Value, PlainText<'static>);

#[test]
fn sfp_plus_modules_decode_to_the_values_ethtool_prints() -> Result<()> {
    // host-01 ice (ethtool 6.15), host-08 sfc (6.2), host-06 ice (6.11, exact match).
    let cases: [SfpCase; 3] = [
        (
            ICE_SFP_PLUS,
            json!({"supported":true,"temperature_c":45.9727,"voltage_v":3.38,"tx_bias_ma":[6.434],"tx_power_mw":[0.5411],"rx_power_mw":[0.6655],"rx_power_kind":"average"}),
            PlainText {
                vendor: "FINISAR CORP.",
                part: "FTLX8574D3BCL",
                serial: "SNX0005",
                date: "241107",
                temperature: 45.97,
                voltage: 3.38,
                bias: &[6.438],
                tx: &[0.5408],
                rx: &[0.6624],
            },
        ),
        (
            SFC_SFP_PLUS,
            json!({"supported":true,"temperature_c":51.2812,"voltage_v":3.3455,"tx_bias_ma":[9.218],"tx_power_mw":[0.5391],"rx_power_mw":[0.5167],"rx_power_kind":"average"}),
            PlainText {
                vendor: "FINISAR CORP.",
                part: "FTLX8574D3BCL",
                serial: "SNX0003",
                date: "170508",
                temperature: 51.26,
                voltage: 3.3455,
                bias: &[9.206],
                tx: &[0.5380],
                rx: &[0.5173],
            },
        ),
        (
            CISCO_SFP_PLUS,
            json!({"supported":true,"temperature_c":47.7305,"voltage_v":3.4041,"tx_bias_ma":[6.51],"tx_power_mw":[0.4261],"rx_power_mw":[0.5293],"rx_power_kind":"average"}),
            PlainText {
                vendor: "CISCO-PROLABS",
                part: "SFP-10G-SR-C",
                serial: "SNXCVR000001",
                date: "260502",
                temperature: 47.73,
                voltage: 3.4041,
                bias: &[6.510],
                tx: &[0.4261],
                rx: &[0.5293],
            },
        ),
    ];
    for (rows, exact, text) in cases {
        let decoded = decode(&dump(384, rows))?;
        let decoded = &decoded["ok"];
        assert_eq!(decoded["diagnostics"], exact);
        assert!(
            agrees(decoded, &text),
            "disagrees with plain-text ethtool: {decoded}"
        );
        assert_eq!(decoded["identifier"], 3);
        assert_eq!(decoded["decoded"], true);
        assert_eq!(decoded["connector"], "LC");
        assert_eq!(
            decoded["nominal"],
            json!({"bitrate_mbd":10300,"wavelength_nm":850})
        );
        assert_eq!(
            decoded["checksums"],
            json!({"base":"ok","extended":"ok","diagnostics":"ok"})
        );
    }
    Ok(())
}

#[test]
fn qsfp28_module_decodes_per_lane_diagnostics() -> Result<()> {
    // host-01 mlx5_core: the lower page and upper page 00h, as the collector reads them.
    let decoded = decode(&dump(256, MLX5_QSFP28))?;
    let decoded = &decoded["ok"];
    assert_eq!(decoded["identifier"], 17);
    assert_eq!(decoded["identifier_name"], "QSFP28");
    assert_eq!(decoded["connector"], "MPO 1x12");
    assert_eq!(decoded["vendor"]["oui"], "00:02:c9");
    assert_eq!(decoded["vendor"]["revision"], "A1");
    assert_eq!(
        decoded["nominal"],
        json!({"wavelength_nm":850.0,"unavailable":["bitrate_mbd"]})
    );
    assert_eq!(decoded["checksums"], json!({"base":"ok","extended":"ok"}));
    assert_eq!(
        decoded["diagnostics"],
        json!({"supported":true,"temperature_c":48.0078,"voltage_v":3.2988,
            "tx_bias_ma":[7.428,7.428,7.428,7.428],"tx_power_mw":[0.7119,0.7119,0.7119,0.7119],
            "rx_power_mw":[0.6893,0.6943,0.7149,0.7025],"rx_power_kind":"average"})
    );
    assert!(
        agrees(
            decoded,
            &PlainText {
                vendor: "FS",
                part: "QSFP-SR4-100G",
                serial: "SNXCVR00007",
                date: "250828",
                temperature: 48.09,
                voltage: 3.3026,
                bias: &[7.428; 4],
                tx: &[0.7117; 4],
                rx: &[0.6883, 0.6943, 0.7153, 0.7030],
            }
        ),
        "disagrees with plain-text ethtool: {decoded}"
    );
    Ok(())
}

#[test]
fn checksum_mismatch_is_reported_not_hidden() -> Result<()> {
    let mut rows = ICE_SFP_PLUS.to_vec();
    // One flipped vendor-name byte breaks the base checksum; the extended one still holds.
    rows[1] = (0x010, "08 03 00 1e 47 49 4e 49 53 41 52 20 43 4f 52 50");
    let decoded = decode(&dump(384, &rows))?;
    assert_eq!(
        decoded["ok"]["checksums"],
        json!({"base":"mismatch","extended":"ok","diagnostics":"ok"})
    );
    assert_eq!(decoded["ok"]["decoded"], true);
    Ok(())
}

#[test]
fn unknown_identifier_returns_identity_bytes_without_guessing() -> Result<()> {
    // CMIS QSFP-DD (0x18): layout not decoded, so only the lower page is ever read.
    let decoded = decode(&dump(
        128,
        &[(0x000, "18 40 00 00 00 00 00 00 00 00 00 00 00 00 00 00")],
    ))?;
    assert_eq!(
        decoded["ok"],
        json!({"decoded":false,"header_hex":"18400000000000000000000000000000","identifier":24,"identifier_name":"QSFP-DD (CMIS)"})
    );
    Ok(())
}

#[test]
fn modules_without_diagnostics_report_none() -> Result<()> {
    let mut rows = ICE_SFP_PLUS.to_vec();
    rows[5] = (0x050, "20 20 20 20 32 34 31 31 30 37 20 20 00 f0 05 5c");
    let decoded = decode(&dump(256, &rows[..6]))?;
    assert_eq!(decoded["ok"]["diagnostics"], json!({"supported":false}));
    assert!(decoded["ok"]["checksums"].get("diagnostics").is_none());
    Ok(())
}

#[test]
fn truncated_pages_are_rejected() -> Result<()> {
    let sfp = dump(96, ICE_SFP_PLUS);
    let qsfp = dump(256, MLX5_QSFP28);
    for data in [&sfp[..95], &qsfp[..223]] {
        let answer = decode(data)?;
        assert_eq!(
            answer["error"],
            "ValueError",
            "accepted {} bytes",
            data.len()
        );
    }
    Ok(())
}

#[test]
fn raw_ethtool_failures_map_to_distinct_errors() -> Result<()> {
    // No errno (the raw-text fallback ran ethtool): the code comes from what ethtool printed.
    for (stderr, code) in [
        (
            "netlink error: Operation not permitted",
            "permission_denied",
        ),
        (
            "Cannot get module EEPROM information: Operation not permitted",
            "permission_denied",
        ),
        (
            "netlink error: Operation not supported",
            "unsupported_platform",
        ),
        ("netlink error: No such device", "target_not_found"),
        ("something else", "dependency_unavailable"),
    ] {
        assert_eq!(
            payload::call(
                "observe_nic_transceiver",
                "error_code",
                json!([null, stderr])
            )?,
            json!({"ok":code}),
            "{stderr}"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ESTUS_TEST_CATALOG_LAB_VM and pinned Runner runtime"]
async fn observe_nic_transceiver() -> Result<()> {
    let guest = catalog::Guest::start_lab().await?;
    let result: Result<()> = async {
        let denied = guest.ordinary("/usr/bin/ethtool -m model0").await?;
        ensure!(
            !denied.status.success(),
            "ordinary module EEPROM read unexpectedly permitted"
        );
        let binding = guest.binding("observe_nic_transceiver", json!({})).await?;
        for invalid in [
            json!({}),
            json!({"interface":"model0", "raw":true}),
            json!({"interface":"model0", "operator_policy":{}}),
            json!({"interface":"model0", "temperature_raw":0}),
        ] {
            binding.reject(invalid).await?;
        }
        let reply = binding.call(json!({"interface":"model0"})).await?;
        let selected = catalog::projection(&reply)?;
        ensure!(
            selected["structured"] == true
                && selected["decoded"] == true
                && selected["identifier"] == 3
                && selected["vendor"]["name"] == "ESTUS TEST"
                && selected["vendor"]["part"] == "SIM-SFP-1"
                && selected["diagnostics"]["supported"] == true
                && selected["checksums"]["base"] == "ok"
                && selected["checksums"]["diagnostics"] == "ok"
                && selected["text"].is_null(),
            "synthetic module projection wrong: {selected}"
        );
        ensure!(
            selected["diagnostics"]["tx_bias_ma"] == json!([4.0])
                && selected["diagnostics"]["tx_power_mw"] == json!([1.0])
                && selected["diagnostics"]["rx_power_mw"] == json!([0.5]),
            "sensor units incorrect: {selected}"
        );
        let management = guest
            .ordinary("/usr/bin/id -u; cat /sys/class/net/management0/operstate")
            .await?;
        ensure!(
            management.status.success() && management.stdout == b"1000\nup\n",
            "ordinary management SSH did not survive module observations"
        );
        Ok(())
    }
    .await;
    let cleanup = guest.stop().await;
    result?;
    cleanup
}
