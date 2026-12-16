"""Live-kernel tests for the netlink/ioctl NIC observe collectors: observe_nic,
observe_nic_rss, observe_nic_stats and observe_network_device. Linux only.

Each collector's `main()` runs for real against a veth pair in a private user and
network namespace, with a stub `estus_runtime` (the harness is tested elsewhere).
veth has channels, link modes, driver info and driver statistics but no rings,
coalescing or RSS, so those must report an explicit "unsupported" answer.

    python3 -I -m unittest discover -s src/native_payload -p 'test_collectors_observenicb.py' -v
"""

import contextlib
import io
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
PAYLOADS = HERE.parent.parent / "catalog" / "payloads"
LINUX = sys.platform.startswith("linux") and hasattr(socket, "AF_NETLINK")

# Runs inside the private namespace: one JSON document with every collector's output.
DRIVER = r"""
import io, json, sys, types, contextlib
libraries, payloads, cases = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
sys.path.insert(0, libraries)
import estus_ethtool
runtime = types.ModuleType('estus_runtime')
sys.modules['estus_runtime'] = runtime
results = []
for tool, request in cases:
    runtime.request = lambda request=request: list(request)
    source = open('%s/%s/collector.py' % (payloads, tool)).read()
    out = io.StringIO()
    code = 0
    with contextlib.redirect_stdout(out):
        try:
            exec(compile(source, tool, 'exec'), {'__name__': '__main__'})
        except SystemExit as exit_:
            code = exit_.code
        except Exception as error:
            code = type(error).__name__
    results.append({'tool': tool, 'exit': code, 'out': out.getvalue()})
print(json.dumps(results))
"""

CASES = [
    ["observe_nic", [{"interface": "estusa", "aspect": "channels"}]],
    ["observe_nic", [{"interface": "estusa", "aspect": "link"}]],
    ["observe_nic", [{"interface": "estusa", "aspect": "rings"}]],
    ["observe_nic", [{"interface": "estusnope0", "aspect": "link"}]],
    ["observe_nic_rss", ["estusa", 0]],
    ["observe_nic_stats", ["estusa", "peer"]],
    ["observe_nic_stats", ["estusa", ""]],
    ["observe_network_device", ["estusa"]],
    ["observe_network_device", ["estusnope0"]],
]


def veth_namespace_available():
    if not LINUX or not shutil.which("unshare") or not shutil.which("ip"):
        return False
    return subprocess.run(["unshare", "-rn", "true"], capture_output=True).returncode == 0


@unittest.skipUnless(veth_namespace_available(), "needs unshare -rn and ip")
class Collectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        script = (
            "ip link add estusa type veth peer name estusb && ip link set estusa up && "
            'exec "$0" -I -c "$1" "$2" "$3" "$4"'
        )
        result = subprocess.run(
            ["unshare", "-rn", "sh", "-c", script, sys.executable, DRIVER,
             str(LIBRARIES), str(PAYLOADS), json.dumps(CASES)],
            capture_output=True, text=True, timeout=120,
        )
        assert result.returncode == 0, result.stderr
        cls.runs = json.loads(result.stdout)

    def result(self, index):
        run = self.runs[index]
        if run["exit"] not in (0, None):
            return run["exit"], json.loads(run["out"])
        return 0, json.loads(run["out"])

    def test_channels_come_from_netlink(self):
        code, value = self.result(0)
        self.assertEqual(code, 0, value)
        self.assertIs(value["structured"], True)
        block = value["channels"]
        self.assertIs(block["supported"], True)
        self.assertGreaterEqual(block["values"]["maximum_rx"], 1)
        self.assertIsInstance(block["values"]["current_rx"], int)
        self.assertNotIn("text", value)

    def test_link_fields_are_typed(self):
        code, value = self.result(1)
        self.assertEqual(code, 0, value)
        values = value["link"]["values"]
        self.assertIsInstance(values["speed"], int)
        self.assertIn(values["duplex"], ("half", "full"))
        self.assertIsInstance(values["auto_negotiation"], bool)
        self.assertIsInstance(values["link_detected"], bool)

    def test_driver_without_rings_is_an_explicit_answer(self):
        code, value = self.result(2)
        self.assertEqual(code, 0, value)
        self.assertIs(value["structured"], True)
        self.assertEqual(value["rings"], {"supported": False, "values": {}})
        self.assertIn("maximum_rx", value["unavailable"])

    def test_missing_interface_is_target_not_found(self):
        run = self.runs[3]
        self.assertEqual(run["exit"], 1)
        self.assertEqual(json.loads(run["out"]), {"estus_error": {"code": "target_not_found"}})
        run = self.runs[8]
        self.assertEqual(json.loads(run["out"]), {"estus_error": {"code": "target_not_found"}})

    def test_rss_unsupported_by_veth(self):
        code, value = self.result(4)
        self.assertEqual(code, 0, value)
        self.assertIs(value["supported"], False)
        self.assertIs(value["structured"], True)
        self.assertEqual(value["indirection"], [])
        self.assertNotIn("hash_key", value)

    def test_driver_statistics_use_the_ioctl(self):
        code, value = self.result(5)
        self.assertEqual(code, 0, value)
        self.assertIs(value["structured"], True)
        names = [counter["name"] for counter in value["counters"]]
        self.assertIn("peer_ifindex", names)
        self.assertTrue(all("peer" in name for name in names), names)
        code, everything = self.result(6)
        self.assertGreaterEqual(everything["total_counters"], value["total_counters"])

    def test_driver_info_is_typed(self):
        code, value = self.result(7)
        self.assertEqual(code, 0, value)
        self.assertIs(value["supported"], True)
        self.assertEqual(value["values"]["driver"], "veth")
        self.assertIs(value["values"]["supports_statistics"], True)
        self.assertIsInstance(value["values"]["supports_test"], bool)


class LinkSpeed(unittest.TestCase):
    """Pure mapping from real linkmodes replies (host-02 sfc 6.4 reports speed 0 with link down)."""

    @classmethod
    def setUpClass(cls):
        previous = sys.modules.get("estus_runtime")
        sys.modules["estus_runtime"] = types.ModuleType("estus_runtime")
        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location("collector_observe_nic", PAYLOADS / "observe_nic" / "collector.py")
            cls.module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cls.module)
        finally:
            if previous is None:
                del sys.modules["estus_runtime"]
            else:
                sys.modules["estus_runtime"] = previous

    def values(self, speed):
        replies = {"linkmodes": {"autoneg": 1, "speed": speed, "duplex": 255, "rate-matching": 0}, "linkstate": {"link": 0}}
        return self.module.map_values("link", replies)

    def test_zero_and_unknown_speed_are_unavailable(self):
        for speed in (0, 0xFFFFFFFF):
            values, unavailable = self.values(speed)
            self.assertNotIn("speed", values)
            self.assertIn("speed", unavailable)
            self.assertEqual(values["auto_negotiation"], True)

    def test_real_speed_is_reported(self):
        values, unavailable = self.values(10000)
        self.assertEqual(values["speed"], 10000)
        self.assertNotIn("speed", unavailable)


class FakeRssEth:
    """The estus_ethtool surface observe_nic_rss uses, netlink and legacy ioctl paths."""

    class EthtoolError(Exception):
        errno = None

        def __init__(self, message="", errno=None):
            super().__init__(message)
            self.errno = errno

    class Unsupported(EthtoolError):
        pass

    class Unavailable(EthtoolError):
        pass

    class NotFound(EthtoolError):
        pass

    class PermissionDenied(EthtoolError):
        pass

    SECRET = bytes(range(0xA0, 0xC8))

    def __init__(self, netlink=False, legacy=None, strset=("toeplitz", "xor", "crc32"), text=""):
        self.netlink = netlink
        self.legacy = legacy
        self.names = strset
        self.text = text
        self.calls = []

    def supports(self, op):
        return self.netlink and op == "rss-get"

    def get(self, op, name):
        self.calls.append("get")
        return {"indir": [0, 1, 0, 1], "hfunc": 1, "hkey": self.SECRET}

    def strset(self, name, set_id):
        if self.names is None:
            raise self.Unavailable("no strset")
        return list(self.names)

    def rxfh_get(self, name):
        self.calls.append("rxfh_get")
        if isinstance(self.legacy, type):
            raise self.legacy("no", 95 if self.legacy is self.Unsupported else 22)
        return self.legacy

    def raw_text(self, args):
        self.calls.append("raw_text")
        return self.text


class RssPaths(unittest.TestCase):
    def run_main(self, eth):
        runtime = types.ModuleType("estus_runtime")
        runtime.request = lambda: ["eth0", 0]
        source = (PAYLOADS / "observe_nic_rss" / "collector.py").read_text()
        out = io.StringIO()
        code = None
        with mock.patch.dict(sys.modules, {"estus_runtime": runtime, "estus_ethtool": eth}), \
                mock.patch.object(socket, "if_nametoindex", lambda name: 2), \
                contextlib.redirect_stdout(out):
            try:
                exec(compile(source, "observe_nic_rss", "exec"), {"__name__": "__main__"})
            except SystemExit as exit_:
                code = exit_.code
        return code, out.getvalue()

    def test_netlink_is_used_when_the_kernel_has_rss_get(self):
        eth = FakeRssEth(netlink=True)
        code, out = self.run_main(eth)
        value = json.loads(out)
        self.assertIsNone(code)
        self.assertEqual(eth.calls, ["get"])
        self.assertIn("netlink", value["source"])
        self.assertEqual(value["indirection"], [0, 1, 0, 1])
        self.assertEqual(value["hash_functions"][0], {"name": "toeplitz", "enabled": True})

    def test_ioctl_is_structured_and_never_emits_the_key(self):
        legacy = {"indir": [1, 0, 1, 0], "hkey": FakeRssEth.SECRET, "hfunc": 2}
        eth = FakeRssEth(legacy=legacy)
        code, out = self.run_main(eth)
        value = json.loads(out)
        self.assertIsNone(code)
        self.assertEqual(eth.calls, ["rxfh_get"])
        self.assertIs(value["structured"], True)
        self.assertIs(value["supported"], True)
        self.assertIn("ioctl", value["source"])
        self.assertEqual(value["indirection"], [1, 0, 1, 0])
        self.assertEqual(value["indirection_size"], 4)
        self.assertEqual(value["hash_functions"][1], {"name": "xor", "enabled": True})
        self.assertNotIn(FakeRssEth.SECRET.hex(), out)
        self.assertNotIn("hkey", out)

    def test_ioctl_without_a_reported_function_or_string_set(self):
        eth = FakeRssEth(legacy={"indir": [0, 0], "hkey": b"", "hfunc": 0}, strset=None)
        value = json.loads(self.run_main(eth)[1])
        self.assertIn("hash_functions", value["unavailable"])
        eth = FakeRssEth(legacy={"indir": [], "hkey": b"", "hfunc": 1}, strset=None)
        value = json.loads(self.run_main(eth)[1])
        self.assertEqual([f["name"] for f in value["hash_functions"]], ["toeplitz", "xor", "crc32"])
        self.assertIn("indirection", value["unavailable"])

    def test_driver_without_rss_is_an_explicit_answer(self):
        code, out = self.run_main(FakeRssEth(legacy=FakeRssEth.Unsupported))
        value = json.loads(out)
        self.assertIsNone(code)
        self.assertIs(value["supported"], False)
        self.assertIs(value["structured"], True)
        self.assertEqual(value["indirection"], [])

    def test_unusable_ioctl_falls_back_to_redacted_text(self):
        text = "RSS hash key:\n" + ":".join("%02x" % b for b in FakeRssEth.SECRET) + "\nRSS hash function:\n    toeplitz: on\n"
        eth = FakeRssEth(legacy=FakeRssEth.EthtoolError, text=text)
        code, out = self.run_main(eth)
        value = json.loads(out)
        self.assertIsNone(code)
        self.assertEqual(eth.calls, ["rxfh_get", "raw_text"])
        self.assertIs(value["structured"], False)
        self.assertIn("toeplitz: on", value["text"])
        self.assertNotIn("RSS hash key", value["text"])
        self.assertNotIn(FakeRssEth.SECRET.hex(), out)


if __name__ == "__main__":
    unittest.main()
