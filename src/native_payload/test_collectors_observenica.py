"""Tests for the netlink-first observe_nic_fec, _pause, _eee and _features collectors.

The collectors read through the estus_ethtool library; here a stand-in object with
the library's interface drives the read paths (netlink answer, Unavailable fallback
to raw text, error classes) and, on Linux with a veth pair, the real library
answers with the driver's "not supported".

    python3 -I -m unittest discover -s src/native_payload -p 'test_collectors_observenica.py' -v
"""

import errno
import importlib.util
import json
import pathlib
import shutil
import subprocess
import sys
import types
import unittest

HERE = pathlib.Path(__file__).resolve().parent
LIBRARIES = HERE / "libraries"
PAYLOADS = HERE.parents[1] / "catalog" / "payloads"
sys.path.insert(0, str(LIBRARIES))


class BoundExceeded(ValueError):
    pass


def load(name):
    runtime = types.ModuleType("estus_runtime")
    runtime.BoundExceeded = BoundExceeded
    runtime.request = lambda: []
    sys.modules["estus_runtime"] = runtime
    spec = importlib.util.spec_from_file_location("collector_" + name, PAYLOADS / name / "collector.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Eth:
    """The library surface the collectors use, with scripted answers."""

    ETH_SS_LINK_MODES = 9

    class EthtoolError(Exception):
        def __init__(self, message="", errno=None):
            Exception.__init__(self, message)
            self.errno = errno

    class Unavailable(EthtoolError):
        pass

    class Unsupported(EthtoolError):
        pass

    def __init__(self, replies=None, text="", names=()):
        self.replies = replies or {}
        self.text = text
        self.names = list(names)
        self.asked = []

    def get(self, op, dev):
        self.asked.append(op)
        reply = self.replies[op]
        if isinstance(reply, Exception):
            raise reply
        return reply

    def strset(self, dev, set_id):
        return self.names

    def raw_text(self, args, timeout=6):
        self.asked.append(args)
        return self.text


class Fec(unittest.TestCase):
    def setUp(self):
        self.fec = load("observe_nic_fec")

    def test_structured_read_names_the_active_mode_from_the_string_set(self):
        eth = Eth({"fec": {"modes": ["RS", "BASER"], "auto": 1, "active": 2}},
                  names=["10baseT/Half", "None", "RS"])
        state = self.fec.read_fec(eth, "fec0")
        self.assertEqual(state["configured"], ["auto", "rs", "baser"])
        self.assertEqual(state["active"], "rs")
        self.assertIs(state["structured"], True)

    def test_unavailable_returns_the_raw_text_unparsed(self):
        text = "FEC parameters for fec0:\nActive FEC encoding: RS\n"
        eth = Eth({"fec": Eth.Unavailable("no family")}, text=text)
        state = self.fec.read_fec(eth, "fec0")
        self.assertEqual((state["structured"], state["text"]), (False, text))
        self.assertNotIn("configured", state)
        self.assertEqual(eth.asked[-1], ["--show-fec", "fec0"])

    def test_oversized_raw_text_is_refused(self):
        eth = Eth({"fec": Eth.Unavailable("no family")}, text="x" * 4096)
        with self.assertRaises(BoundExceeded):
            self.fec.read_fec(eth, "fec0")

    def test_error_classes_map_to_the_closed_codes(self):
        class PermissionDenied(Eth.EthtoolError):
            pass

        class NotFound(Eth.EthtoolError):
            pass

        for error, code in [
            (Eth.Unsupported("x"), "unsupported_platform"),
            (PermissionDenied("x"), "permission_denied"),
            (NotFound("x"), "target_not_found"),
            (Eth.EthtoolError("x", errno.ETIMEDOUT), "timeout"),
            (Eth.EthtoolError("x", 22), "dependency_unavailable"),
        ]:
            self.assertEqual(self.fec.failure_code(error), code)


class Pause(unittest.TestCase):
    def setUp(self):
        self.pause = load("observe_nic_pause")

    def test_structured_read(self):
        eth = Eth({"pause": {"autoneg": 1, "rx": 1, "tx": 0}})
        self.assertEqual(self.pause.read_pause(eth, "p0"),
                         {"structured": True, "autoneg": True, "rx": True, "tx": False,
                          "source": self.pause.SOURCE})

    def test_unavailable_returns_the_raw_text_unparsed(self):
        eth = Eth({"pause": Eth.Unavailable("no family")}, text="Pause parameters for p0:\n")
        state = self.pause.read_pause(eth, "p0")
        self.assertEqual((state["structured"], state["text"]), (False, "Pause parameters for p0:\n"))
        self.assertEqual(eth.asked[-1], ["-a", "p0"])


class Eee(unittest.TestCase):
    def setUp(self):
        self.eee = load("observe_nic_eee")

    def test_structured_read_takes_supported_modes_from_the_mask(self):
        class Bits(list):
            mask = ["100baseT/Full", "1000baseT/Full"]

        eth = Eth({"eee": {"modes-ours": Bits(["100baseT/Full"]), "modes-peer": [], "active": 0,
                           "enabled": 1, "tx-lpi-enabled": 1, "tx-lpi-timer": 17}})
        state = self.eee.read_eee(eth, "e0")
        self.assertEqual(state["supported_modes"], ["100baseT/Full", "1000baseT/Full"])
        self.assertEqual(state["advertised_modes"], ["100baseT/Full"])
        self.assertEqual((state["tx_lpi_timer_us"], state["structured"]), (17, True))

    def test_unavailable_returns_the_raw_text_unparsed(self):
        eth = Eth({"eee": Eth.Unavailable("no family")}, text="EEE settings for e0:\n")
        state = self.eee.read_eee(eth, "e0")
        self.assertEqual((state["structured"], state["text"]), (False, "EEE settings for e0:\n"))
        self.assertEqual(eth.asked[-1], ["--show-eee", "e0"])


class Features(unittest.TestCase):
    def setUp(self):
        self.features = load("observe_nic_features")

    def test_structured_read_uses_the_bitset_mask_as_the_known_names(self):
        class Bits(list):
            def __init__(self, names, mask):
                list.__init__(self, names)
                self.mask = mask

        names = ["rx-checksum", "rx-gro", "rx-lro"]
        eth = Eth({"features": {
            "hw": Bits(["rx-gro"], names), "wanted": Bits(["rx-checksum", "rx-gro"], None),
            "active": Bits(["rx-checksum", "rx-gro"], None), "nochange": Bits(["rx-checksum"], None)}})
        state = self.features.read_features(eth, "e0")
        self.assertEqual(state["features"], {
            "rx_checksumming": "on [fixed]", "generic_receive_offload": "on",
            "large_receive_offload": "off [fixed]"})
        self.assertIn("tx_checksumming", state["unavailable"])
        self.assertIs(state["structured"], True)

    def test_unavailable_returns_truncated_raw_text(self):
        text = ("Features for e0:\n" + "x" * 999 + "\n") * 20
        eth = Eth({"features": Eth.Unavailable("no family")}, text=text)
        state = self.features.read_features(eth, "e0")
        self.assertIs(state["structured"], False)
        self.assertTrue(state["truncated"] and state["omitted_records"] > 0)
        self.assertTrue(text.startswith(state["text"]) and len(state["text"]) <= 16384)
        self.assertNotIn("features", state)


FEATURES_PROBE = """
import importlib.util, json, sys, types
sys.path.insert(0, sys.argv[1])
runtime = types.ModuleType('estus_runtime')
runtime.BoundExceeded = ValueError
sys.modules['estus_runtime'] = runtime
spec = importlib.util.spec_from_file_location('collector', sys.argv[2])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
import estus_ethtool as eth
print(json.dumps(module.read_features(eth, 'estusa')))
"""


VETH_PROBE = """
import json, sys
sys.path.insert(0, sys.argv[1])
import estus_ethtool as eth
out = {}
for op in ('fec', 'pause'):
    try:
        eth.get(op, 'estusa')
        out[op] = 'ok'
    except eth.EthtoolError as error:
        out[op] = type(error).__name__
out['driver'] = eth.drvinfo('estusa')['driver']
print(json.dumps(out))
"""


def veth_available():
    if not sys.platform.startswith("linux") or not shutil.which("unshare") or not shutil.which("ip"):
        return False
    return subprocess.run(["unshare", "-rn", "true"], capture_output=True).returncode == 0


@unittest.skipUnless(veth_available(), "needs Linux, unshare -rn and ip")
class Veth(unittest.TestCase):
    def test_veth_has_no_fec_or_pause_and_reports_its_driver(self):
        script = ('ip link add estusa type veth peer name estusb && ip link set estusa up && '
                  'exec "$0" -I -c "$1" "$2"')
        result = subprocess.run(
            ["unshare", "-rn", "sh", "-c", script, sys.executable, VETH_PROBE, str(LIBRARIES)],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        seen = json.loads(result.stdout)
        self.assertEqual(seen["driver"], "veth", seen)
        self.assertEqual(seen["fec"], "Unsupported", seen)
        self.assertEqual(seen["pause"], "Unsupported", seen)

    def test_features_collector_reads_a_veth_through_netlink(self):
        script = ('ip link add estusa type veth peer name estusb && ip link set estusa up && '
                  'exec "$0" -I -c "$1" "$2" "$3"')
        collector = str(PAYLOADS / "observe_nic_features" / "collector.py")
        result = subprocess.run(
            ["unshare", "-rn", "sh", "-c", script, sys.executable, FEATURES_PROBE, str(LIBRARIES), collector],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        state = json.loads(result.stdout)
        self.assertIs(state["structured"], True, state)
        self.assertIn("scatter_gather", state["features"], state)
        self.assertIn("rx_checksumming", state["features"], state)
        self.assertRegex(state["features"]["large_receive_offload"], r"^(on|off)( \[fixed\])?$", state)


if __name__ == "__main__":
    unittest.main()
