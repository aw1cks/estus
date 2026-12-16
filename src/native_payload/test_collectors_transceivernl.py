"""Tests for the observe_nic_transceiver collector's netlink path.

The decoders are covered by tests/catalog/observe_nic_transceiver.rs; here the EEPROM is read
the way the collector reads it (128-byte half pages, SFF-8472 A0h/A2h and SFF-8636 upper page
00h) through a fake `estus_ethtool`, and, on Linux, through the real library against the
kernel (`lo` and a veth pair in a private user and network namespace). Neither has a module
EEPROM, so the live checks cover request encoding, the kernel's answer and the error codes.

    python3 -I -m unittest discover -s src/native_payload -p 'test_collectors_transceivernl.py' -v
"""

import errno
import importlib.util
import json
import pathlib
import shutil
import socket
import subprocess
import sys
import types
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
LIBRARIES = HERE / "libraries"
COLLECTOR = HERE.parent.parent / "catalog" / "payloads" / "observe_nic_transceiver" / "collector.py"
LINUX = sys.platform.startswith("linux") and hasattr(socket, "AF_NETLINK")

# Rows of `ethtool -m <if> hex on` captured on real servers; omitted rows are zero.
ICE_SFP_PLUS = {
    0x000: "03 04 07 10 00 00 00 00 00 00 00 06 67 00 00 00",
    0x010: "08 03 00 1e 46 49 4e 49 53 41 52 20 43 4f 52 50",
    0x020: "2e 20 20 20 00 00 90 65 46 54 4c 58 38 35 37 34",
    0x030: "44 33 42 43 4c 20 20 20 41 20 20 20 03 52 00 4b",
    0x040: "00 1a 00 00 53 4e 58 30 30 30 35 20 20 20 20 20",
    0x050: "20 20 20 20 32 34 31 31 30 37 20 20 68 f0 05 c4",
    0x100: "4e 00 f3 00 49 00 f8 00 90 88 71 48 8c a0 75 30",
    0x110: "19 64 07 d0 18 6a 09 c4 27 10 09 d0 1f 07 0c 5a",
    0x120: "27 10 00 64 1f 07 00 9e 00 00 00 00 00 00 00 00",
    0x140: "00 00 00 00 3f 80 00 00 00 00 00 00 01 00 00 00",
    0x150: "01 00 00 00 01 00 00 00 01 00 00 00 00 00 00 85",
    0x160: "2d f9 84 08 0c 91 15 23 19 ff 00 00 00 00 30 00",
    0x170: "00 00 00 00 00 00 01 00 ff ff ff ff ff ff ff 01",
}
MLX5_QSFP28 = {
    0x000: "11 08 02 00 00 00 00 00 00 00 00 00 00 00 00 00",
    0x010: "00 00 00 00 00 00 30 02 00 00 80 dc 00 00 00 00",
    0x020: "00 00 1a ed 1b 1f 1b ed 1b 71 0e 82 0e 82 0e 82",
    0x030: "0e 82 1b cf 1b cf 1b cf 1b cf 00 00 00 00 00 00",
    0x080: "11 8c 0c 80 00 00 00 00 00 00 00 05 ff 00 00 23",
    0x090: "00 00 32 00 46 53 20 20 20 20 20 20 20 20 20 20",
    0x0a0: "20 20 20 20 1f 00 02 c9 51 53 46 50 2d 53 52 34",
    0x0b0: "2d 31 30 30 47 20 20 20 41 31 42 68 0b b8 46 8f",
    0x0c0: "02 07 f5 1e 53 4e 58 43 56 52 30 30 30 30 37 20",
    0x0d0: "20 20 20 20 32 35 30 38 32 38 20 20 0c 35 20 71",
    0x0e0: "35 33 35 46 4d 41 34 33 32 46 30 31 39 32 20 20",
    0x0f0: "00 00 00 00 00 00 00 00 00 00 01 00 0e 30 00 00",
}


def image(rows, length=512):
    data = bytearray(length)
    for offset, row in rows.items():
        data[offset:offset + 16] = bytes.fromhex(row.replace(" ", ""))
    return data


def load_collector():
    runtime = types.ModuleType("estus_runtime")
    runtime.BoundExceeded = type("BoundExceeded", (ValueError,), {})
    spec = importlib.util.spec_from_file_location("transceiver_collector", COLLECTOR)
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, {"estus_runtime": runtime}):
        spec.loader.exec_module(module)
    return module


class FakeEthtool:
    """The part of estus_ethtool the collector uses, over an in-memory module EEPROM.

    `eeprom` maps a 2-wire address to its 256 bytes (lower page, upper page 00h).
    """

    class EthtoolError(Exception):
        def __init__(self, message="", errno=None):
            Exception.__init__(self, message)
            self.errno = errno

    class Unavailable(EthtoolError):
        pass

    def __init__(self, eeprom=None, text="", unavailable=False, short=False):
        self.eeprom = eeprom or {}
        self.text = text
        self.unavailable = unavailable
        self.short = short
        self.requests = []
        self.raw_calls = []

    def get(self, op, ifname, attrs=None, *, timeout=5):
        assert op == "module-eeprom", op
        self.requests.append((ifname, dict(attrs)))
        if self.unavailable:
            raise self.Unavailable("the kernel does not implement module-eeprom-get")
        start = attrs["offset"]
        data = bytes(self.eeprom[attrs["i2c-address"]][start:start + attrs["length"]])
        return {"data": data[:-1] if self.short else data}

    def raw_text(self, args, *, timeout=6, max_bytes=65536):
        self.raw_calls.append((list(args), timeout, max_bytes))
        return self.text


class ReadPathTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.collector = load_collector()

    def collect(self, eth):
        return self.collector.collect(eth, "eth0")

    @staticmethod
    def reads(eth):
        return [(a["i2c-address"], a["offset"], a["length"], a["page"]) for _, a in eth.requests]

    def test_sfp_reads_both_a0_halves_then_the_first_a2_half(self):
        eth = FakeEthtool({0x50: image(ICE_SFP_PLUS)[:256], 0x51: image(ICE_SFP_PLUS)[256:]})
        result = self.collect(eth)
        self.assertEqual(self.reads(eth), [(0x50, 0, 128, 0), (0x50, 128, 128, 0), (0x51, 0, 128, 0)])
        self.assertEqual({ifname for ifname, _ in eth.requests}, {"eth0"})
        self.assertIs(result["structured"], True)
        self.assertEqual(result["identifier"], 3)
        self.assertEqual(result["vendor"]["part"], "FTLX8574D3BCL")
        self.assertEqual(result["checksums"], {"base": "ok", "extended": "ok", "diagnostics": "ok"})
        self.assertEqual(result["diagnostics"], {
            "supported": True, "temperature_c": 45.9727, "voltage_v": 3.38, "tx_bias_ma": [6.434],
            "tx_power_mw": [0.5411], "rx_power_mw": [0.6655], "rx_power_kind": "average"})
        self.assertEqual(eth.raw_calls, [])

    def test_sfp_without_diagnostics_skips_the_a2_read(self):
        a0 = image(ICE_SFP_PLUS)[:256]
        a0[92] = 0x00  # no digital diagnostics
        eth = FakeEthtool({0x50: a0})
        result = self.collect(eth)
        self.assertEqual(self.reads(eth), [(0x50, 0, 128, 0), (0x50, 128, 128, 0)])
        self.assertEqual(result["diagnostics"], {"supported": False})

    def test_sfp_needing_an_address_change_skips_the_a2_read(self):
        a0 = image(ICE_SFP_PLUS)[:256]
        a0[92] |= 0x04  # diagnostics only after a module address change
        eth = FakeEthtool({0x50: a0})
        self.assertEqual(self.collect(eth)["diagnostics"], {"supported": False})
        self.assertEqual(len(eth.requests), 2)

    def test_qsfp_reads_the_lower_page_and_upper_page_00h(self):
        eth = FakeEthtool({0x50: image(MLX5_QSFP28, 256)})
        result = self.collect(eth)
        self.assertEqual(self.reads(eth), [(0x50, 0, 128, 0), (0x50, 128, 128, 0)])
        self.assertEqual(result["identifier_name"], "QSFP28")
        self.assertEqual(result["vendor"]["part"], "QSFP-SR4-100G")
        self.assertEqual(result["diagnostics"]["temperature_c"], 48.0078)
        self.assertEqual(result["diagnostics"]["rx_power_mw"], [0.6893, 0.6943, 0.7149, 0.7025])

    def test_unknown_identifier_reads_only_the_lower_page(self):
        lower = bytearray(256)
        lower[0] = 0x18  # CMIS QSFP-DD: not decoded
        eth = FakeEthtool({0x50: lower})
        result = self.collect(eth)
        self.assertEqual(self.reads(eth), [(0x50, 0, 128, 0)])
        self.assertEqual(result["decoded"], False)
        self.assertEqual(result["identifier_name"], "QSFP-DD (CMIS)")
        self.assertIs(result["structured"], True)

    def test_a_short_read_is_rejected(self):
        with self.assertRaises(ValueError):
            self.collect(FakeEthtool({0x50: image(ICE_SFP_PLUS)[:256]}, short=True))

    def test_without_the_netlink_request_ethtool_text_comes_back_unparsed(self):
        eth = FakeEthtool(text="Identifier : 0x03 (SFP)\n", unavailable=True)
        result = self.collect(eth)
        self.assertEqual(result, {
            "structured": False, "source": self.collector.TEXT_SOURCE, "text": "Identifier : 0x03 (SFP)\n"})
        self.assertEqual(eth.raw_calls, [(["-m", "eth0"], self.collector.TEXT_TIMEOUT, self.collector.TEXT_BOUND)])


class ErrorCodeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.collector = load_collector()

    def test_errno_picks_the_code(self):
        for code, expected in [
            (errno.EPERM, "permission_denied"),
            (errno.EACCES, "permission_denied"),
            (errno.EOPNOTSUPP, "unsupported_platform"),
            (errno.ENODEV, "target_not_found"),
            (errno.ETIMEDOUT, "timeout"),
            (errno.EIO, "dependency_unavailable"),
        ]:
            self.assertEqual(self.collector.error_code(code, "ignored by errno"), expected, code)

    def test_without_errno_the_ethtool_message_picks_it(self):
        self.assertEqual(self.collector.error_code(None, "netlink error: Operation not permitted"), "permission_denied")
        self.assertEqual(self.collector.error_code(None, "ethtool failed"), "dependency_unavailable")


# Runs inside a private namespace: what the collector's netlink path does on interfaces
# without a module EEPROM.
PROBE = """
import importlib.util, json, sys, types
libraries, collector_path = sys.argv[1:3]
sys.path.insert(0, libraries)
import estus_ethtool as eth
runtime = types.ModuleType('estus_runtime')
runtime.BoundExceeded = type('BoundExceeded', (ValueError,), {})
sys.modules['estus_runtime'] = runtime
spec = importlib.util.spec_from_file_location('collector', collector_path)
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)
out = {}
for name in sys.argv[3:]:
    try:
        collector.collect(eth, name)
        out[name] = 'collected'
    except eth.EthtoolError as error:
        out[name] = [type(error).__name__, collector.error_code(error.errno, str(error))]
print(json.dumps(out))
"""


def namespace_available():
    if not LINUX or not shutil.which("unshare") or not shutil.which("ip"):
        return False
    return subprocess.run(["unshare", "-rn", "true"], capture_output=True).returncode == 0


@unittest.skipUnless(namespace_available(), "needs unshare -rn and ip")
class KernelTest(unittest.TestCase):
    def test_interfaces_without_a_module_eeprom_are_unsupported(self):
        script = (
            "ip link add estusa type veth peer name estusb && ip link set estusa up && "
            'exec "$0" -I -c "$1" "$2" "$3" lo estusa estusnope0'
        )
        result = subprocess.run(
            ["unshare", "-rn", "sh", "-c", script, sys.executable, PROBE, str(LIBRARIES), str(COLLECTOR)],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "lo": ["Unsupported", "unsupported_platform"],
            "estusa": ["Unsupported", "unsupported_platform"],
            "estusnope0": ["NotFound", "target_not_found"],
        })


if __name__ == "__main__":
    unittest.main()
