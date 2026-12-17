"""Tests for the netlink NIC change collectors (fec, eee, pause, features).

The collectors' `change` functions take the ethtool library as a parameter, so
they run here against a scripted fake, and against a real kernel (a veth pair in
a private user and network namespace) for the one feature veth supports.

    python3 -I -m unittest discover -s src/native_payload -p 'test_collectors_changenica.py' -v
"""

import importlib.util
import json
import pathlib
import shutil
import socket
import subprocess
import sys
import types
import unittest

HERE = pathlib.Path(__file__).resolve().parent
PAYLOADS = HERE.parent.parent / "catalog" / "payloads"
LIBRARIES = HERE / "libraries"
LINUX = sys.platform.startswith("linux") and hasattr(socket, "AF_NETLINK")


class Marks:
    started = 0


def runtime_stub():
    stub = types.ModuleType("estus_runtime")
    Marks.started = 0

    def mutation_started():
        Marks.started += 1

    stub.mutation_started = mutation_started
    stub.request = lambda: []
    return stub


def load(tool):
    sys.modules["estus_runtime"] = runtime_stub()
    spec = importlib.util.spec_from_file_location("collector_" + tool, PAYLOADS / tool / "collector.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Unavailable(Exception):
    pass


class Bits(list):
    def __init__(self, names=(), mask=None):
        list.__init__(self, names)
        self.mask = mask


class FakeEth:
    """Scripted ethtool library: `replies` is a queue of get results (or exceptions)."""

    Unavailable = Unavailable

    def __init__(self, replies):
        self.replies = list(replies)
        self.sets = []

    def get(self, op, dev):
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply

    def set(self, op, dev, attrs):
        self.sets.append((op, dev, attrs))

    @staticmethod
    def bitset(on=(), off=(), nomask=False):
        return {"on": list(on), "off": list(off)}


class Fec(unittest.TestCase):
    def setUp(self):
        self.fec = load("change_nic_fec")

    def test_refuses_before_any_mutation_when_netlink_is_unavailable(self):
        eth = FakeEth([Unavailable("no family")])
        with self.assertRaises(Unavailable):
            self.fec.change(eth, "fec0", "rs")
        self.assertEqual((eth.sets, Marks.started), ([], 0))
        self.assertEqual(self.fec.failure_code(Unavailable()), "unsupported_platform")

    def test_set_selects_exactly_one_encoding_and_verifies_configured(self):
        eth = FakeEth([
            {"modes": Bits(["None"]), "auto": 0, "active": 49},
            {"modes": Bits(["RS"]), "auto": 0, "active": 125},
        ])
        before, after, changed = self.fec.change(eth, "fec0", "rs")
        self.assertEqual((before["configured"], after["configured"], changed), (["off"], ["rs"], True))
        self.assertEqual(after["active"], "none")
        self.assertEqual(Marks.started, 1)
        self.assertEqual(eth.sets, [("fec", "fec0", {"modes": {"on": [50], "off": [49, 51, 74]}, "auto": 0})])

    def test_matching_state_is_not_mutated(self):
        eth = FakeEth([{"modes": Bits(["RS"]), "auto": 0, "active": 50}])
        self.assertFalse(self.fec.change(eth, "fec0", "rs")[2])
        self.assertEqual((eth.sets, Marks.started), ([], 0))

    def test_readback_mismatch_fails(self):
        eth = FakeEth([{"modes": Bits(["None"])}, {"modes": Bits(["None"])}])
        with self.assertRaises(ValueError):
            self.fec.change(eth, "fec0", "rs")

    def test_auto_reverts_with_every_encoding_off_and_verifies_the_auto_flag(self):
        # host-01 mlx5_core 100G: explicit rs, then back to auto; active vanishes while retraining.
        eth = FakeEth([
            {"modes": Bits(["RS"]), "auto": 0},
            {"modes": Bits([]), "auto": 1},
        ])
        before, after, changed = self.fec.change(eth, "fec0", "auto")
        self.assertEqual((before["configured"], after["configured"], after["active"], changed), (["rs"], ["auto"], "none", True))
        self.assertEqual(eth.sets, [("fec", "fec0", {"modes": {"on": [], "off": [49, 50, 51, 74]}, "auto": 1})])
        self.assertEqual(Marks.started, 1)

    def test_auto_already_selected_is_not_mutated_even_when_modes_are_listed(self):
        # ice lists the encodings it chooses among alongside auto.
        eth = FakeEth([{"modes": Bits(["RS", "BASER"]), "auto": 1, "active": 49}])
        self.assertFalse(self.fec.change(eth, "fec0", "auto")[2])
        self.assertEqual((eth.sets, Marks.started), ([], 0))

    def test_auto_readback_without_auto_flag_fails(self):
        eth = FakeEth([{"modes": Bits(["RS"]), "auto": 0}, {"modes": Bits(["RS"]), "auto": 0}])
        with self.assertRaises(ValueError):
            self.fec.change(eth, "fec0", "auto")

    def test_settling_status_distinguishes_already_down_from_dropped_link(self):
        self.assertEqual(self.fec.settling_status(False, 0, 0, "none")[0], False)
        settling, note = self.fec.settling_status(True, 0, 0, "none")
        self.assertFalse(settling)
        self.assertIn("no carrier before or after", note)
        settling, note = self.fec.settling_status(True, 1, 0, "none")
        self.assertTrue(settling)
        self.assertIn("link_settling", note)
        settling, _ = self.fec.settling_status(True, 1, 1, "none")
        self.assertTrue(settling)
        settling, _ = self.fec.settling_status(True, None, 0, "none")
        self.assertTrue(settling)
        settling, _ = self.fec.settling_status(True, 1, 1, "rs")
        self.assertFalse(settling)


class Eee(unittest.TestCase):
    def setUp(self):
        self.eee = load("change_nic_eee")

    def test_disable_sets_only_enabled_and_verifies_enabled_alone(self):
        on = {"enabled": 1, "tx-lpi-enabled": 1, "tx-lpi-timer": 9, "modes-ours": Bits(["100baseT/Full"], ["100baseT/Full"])}
        off = dict(on, enabled=0)
        eth = FakeEth([on, off])
        _, after, changed = self.eee.change(eth, "model0", False, 0)
        self.assertEqual((changed, after["enabled"]), (True, False))
        self.assertEqual(eth.sets, [("eee", "model0", {"enabled": 0})])

    def test_enable_sets_lpi_and_timer(self):
        off = {"enabled": 0, "tx-lpi-enabled": 0}
        on = {"enabled": 1, "tx-lpi-enabled": 1, "tx-lpi-timer": 237}
        eth = FakeEth([off, on])
        self.eee.change(eth, "model0", True, 237)
        self.assertEqual(eth.sets[0][2], {"enabled": 1, "tx-lpi-enabled": 1, "tx-lpi-timer": 237})

    def test_enable_with_the_current_timer_sends_enabled_alone(self):
        # host-06 igb: EEE disabled, Tx LPI timer 0; any tx-lpi attribute is EINVAL.
        off = {"enabled": 0, "tx-lpi-enabled": 0, "tx-lpi-timer": 0}
        on = {"enabled": 1, "tx-lpi-enabled": 1, "tx-lpi-timer": 0}
        eth = FakeEth([off, on])
        _, after, changed = self.eee.change(eth, "model0", True, 0)
        self.assertEqual((changed, after["enabled"]), (True, True))
        self.assertEqual(eth.sets, [("eee", "model0", {"enabled": 1})])

    def test_enable_with_a_different_timer_adds_lpi_attributes_and_verifies_timer(self):
        on = {"enabled": 1, "tx-lpi-enabled": 1, "tx-lpi-timer": 0}
        eth = FakeEth([on, dict(on, **{"tx-lpi-timer": 100})])
        self.eee.change(eth, "model0", True, 100)
        self.assertEqual(eth.sets[0][2], {"enabled": 1, "tx-lpi-enabled": 1, "tx-lpi-timer": 100})
        with self.assertRaises(ValueError):
            self.eee.change(FakeEth([on, on]), "model0", True, 100)

    def test_enable_matching_state_and_timer_is_not_mutated(self):
        eth = FakeEth([{"enabled": 1, "tx-lpi-enabled": 1, "tx-lpi-timer": 0}])
        self.assertFalse(self.eee.change(eth, "model0", True, 0)[2])
        self.assertEqual((eth.sets, Marks.started), ([], 0))

    def test_enable_is_idempotent_when_driver_leaves_tx_lpi_off(self):
        # host-03 i40e: enabled=1, tx-lpi-enabled=0, tx-lpi-timer=0.
        off = {"enabled": 0, "tx-lpi-enabled": 0, "tx-lpi-timer": 0}
        on_no_lpi = {"enabled": 1, "tx-lpi-enabled": 0, "tx-lpi-timer": 0}
        eth = FakeEth([off, on_no_lpi, on_no_lpi])
        _, after, changed = self.eee.change(eth, "model0", True, 0)
        self.assertEqual((changed, after["enabled"], after["tx_lpi_enabled"]), (True, True, False))
        self.assertEqual(eth.sets, [("eee", "model0", {"enabled": 1})])
        # Repeating the same call must be a no-op, not send tx-lpi attributes.
        _, after2, changed2 = self.eee.change(eth, "model0", True, 0)
        self.assertEqual((changed2, after2["enabled"], after2["tx_lpi_enabled"]), (False, True, False))
        self.assertEqual(len(eth.sets), 1)

    def test_unsupported_reads_refuse_unchanged(self):
        eth = FakeEth([Unavailable("no eee")])
        with self.assertRaises(Unavailable):
            self.eee.change(eth, "model0", True, 1)
        self.assertEqual((eth.sets, Marks.started), ([], 0))


class Simple(unittest.TestCase):
    def test_pause_sets_autoneg_off_and_reads_back(self):
        pause = load("change_nic_pause")
        eth = FakeEth([{"autoneg": 1, "rx": 1, "tx": 1}, {"autoneg": 0, "rx": 0, "tx": 1}])
        before, after = pause.change(eth, "pause0", False, True)
        self.assertEqual((before["autoneg"], after), (True, {"autoneg": False, "rx": False, "tx": True}))
        self.assertEqual(eth.sets, [("pause", "pause0", {"autoneg": 0, "rx": 0, "tx": 1})])
        with self.assertRaises(ValueError):
            pause.change(FakeEth([{"autoneg": 0, "rx": 1, "tx": 1}, {"autoneg": 0, "rx": 1, "tx": 1}]),
                         "pause0", False, False)

    def test_features_toggle_gro_by_name(self):
        features = load("change_nic_features")
        eth = FakeEth([
            {"hw": Bits(["rx-gro"]), "active": Bits(["rx-gro"]), "nochange": Bits([])},
            {"hw": Bits(["rx-gro"]), "active": Bits([]), "nochange": Bits([])},
        ])
        self.assertEqual(features.change(eth, "tune0", False), ({"enabled": True}, {"enabled": False}))
        self.assertEqual(eth.sets, [("features", "tune0", {"wanted": {"on": [], "off": ["rx-gro"]}})])


# Runs inside the private namespace against the real kernel and the shipped library.
VETH_PROBE = """
import importlib.util, json, sys, types
sys.path.insert(0, sys.argv[1])
stub = types.ModuleType('estus_runtime')
stub.mutation_started = lambda: None
sys.modules['estus_runtime'] = stub
import estus_ethtool as eth
spec = importlib.util.spec_from_file_location('collector', sys.argv[2])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
# The initial GRO state differs between kernels: drive it to a known one first.
module.change(eth, 'estusa', True)
on_before, on = module.change(eth, 'estusa', True)
before, after = module.change(eth, 'estusa', False)
print(json.dumps([on_before, on, before, after, eth.get('features', 'estusa')['active'].count('rx-gro')]))
"""


def veth_namespace_available():
    if not LINUX or not shutil.which("unshare") or not shutil.which("ip"):
        return False
    return subprocess.run(["unshare", "-rn", "true"], capture_output=True).returncode == 0


@unittest.skipUnless(veth_namespace_available(), "needs unshare -rn and ip")
class Veth(unittest.TestCase):
    def test_features_collector_toggles_gro_through_netlink(self):
        script = (
            "ip link add estusa type veth peer name estusb && ip link set estusa up && "
            'exec "$0" -I -c "$1" "$2" "$3"'
        )
        collector = str(PAYLOADS / "change_nic_features" / "collector.py")
        result = subprocess.run(
            ["unshare", "-rn", "sh", "-c", script, sys.executable, VETH_PROBE, str(LIBRARIES), collector],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        on_before, on, before, after, active = json.loads(result.stdout)
        self.assertEqual((on_before, on, before, after), (
            {"enabled": True}, {"enabled": True}, {"enabled": True}, {"enabled": False}))
        self.assertEqual(active, 0)


if __name__ == "__main__":
    unittest.main()
