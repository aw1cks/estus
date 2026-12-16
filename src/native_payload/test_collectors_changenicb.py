"""Tests for the change_nic_{channels,rings,coalesce,rss} collectors on estus_ethtool.

Pure mapping functions run anywhere; the live part (Linux only) drives the collectors'
main() against a real veth pair in a private user and network namespace, the same way
test_ethtool_kernel.py does: channels get/set over netlink and the refusal path of
rings, coalesce and rss (veth lacks them).

    python3 -I -m unittest discover -s src/native_payload -p 'test_collectors_changenicb.py' -v
"""

import contextlib
import errno as errno_codes
import importlib.util
import io
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
LIBRARIES = HERE / "libraries"
ROOT = HERE.parent.parent
LINUX = sys.platform.startswith("linux") and hasattr(socket, "AF_NETLINK")


def load(tool):
    runtime = types.ModuleType("estus_runtime")
    previous = sys.modules.get("estus_runtime")
    sys.modules["estus_runtime"] = runtime
    try:
        spec = importlib.util.spec_from_file_location(
            "collector_" + tool, ROOT / "catalog" / "payloads" / tool / "collector.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        if previous is None:
            del sys.modules["estus_runtime"]
        else:
            sys.modules["estus_runtime"] = previous
    return module


class Unavailable(Exception):
    errno = None


class Unsupported(Exception):
    errno = 95


class PermissionDenied(Exception):
    errno = 1


class NotFound(Exception):
    errno = 19


class Timeout(Exception):
    errno = errno_codes.ETIMEDOUT


class Failed(Exception):
    errno = 22


class Mapping(unittest.TestCase):
    def test_error_codes_follow_library_error_classes(self):
        for tool in ("change_nic_channels", "change_nic_rings", "change_nic_coalesce", "change_nic_rss"):
            code = load(tool).error_code
            self.assertEqual(code(Unavailable()), "unsupported_platform")
            self.assertEqual(code(Unsupported()), "unsupported_platform")
            self.assertEqual(code(PermissionDenied()), "permission_denied")
            self.assertEqual(code(NotFound()), "target_not_found")
            self.assertEqual(code(Timeout()), "timeout")
            self.assertEqual(code(Failed()), "dependency_unavailable")

    def test_rss_presets_are_the_standard_key_and_its_byte_rotation(self):
        rss = load("change_nic_rss")
        standard = rss.plan_key("standard")
        rotated = rss.plan_key("rotated")
        self.assertEqual(len(standard), 40)
        self.assertEqual(rotated, standard[1:] + standard[:1])
        self.assertEqual(rss.rss_key({"hkey": standard}), standard)
        self.assertIsNone(rss.rss_key({}))
        with self.assertRaises(ValueError):
            rss.rss_key({"hkey": standard[:39]})
        with self.assertRaises(ValueError):
            rss.plan_key("arbitrary")


class FakeEth:
    """The estus_ethtool surface change_nic_rss uses, with the legacy ioctl and netlink paths recorded."""

    class EthtoolError(Exception):
        errno = None

    class Unsupported(EthtoolError):
        errno = 95

    class Unavailable(EthtoolError):
        errno = None

    def __init__(self, key, netlink=(), hkey_visible=True, get_error=None):
        self.key = key
        self.netlink = set(netlink)
        self.hkey_visible = hkey_visible
        self.get_error = get_error
        self.calls = []

    def supports(self, op):
        return op in self.netlink

    def drvinfo(self, name):
        return {"driver": "fake"}

    def get(self, op, name):
        self.calls.append(("get", op))
        return {"hkey": self.key, "hfunc": 1} if self.hkey_visible else {"hfunc": 1}

    def set(self, op, name, attrs):
        self.calls.append(("set", op, attrs))
        self.key = attrs["hkey"]

    def rxfh_get(self, name):
        self.calls.append(("rxfh_get",))
        if self.get_error:
            raise self.get_error("no rss")
        return {"indir": [0, 1], "hkey": self.key if self.hkey_visible else b"", "hfunc": 1}

    def rxfh_set(self, name, *, hkey=None, indir=None):
        self.calls.append(("rxfh_set", hkey, indir))
        self.key = hkey


class CoalesceAdaptive(unittest.TestCase):
    """Real coalesce replies: host-01 mlx5_core (DIM on) and host-06 igb (no tx-max-frames)."""

    MLX5 = {"rx-usecs": 8, "rx-max-frames": 128, "tx-usecs": 8, "tx-max-frames": 128,
            "use-adaptive-rx": 1, "use-adaptive-tx": 1, "use-cqe-mode-tx": 0, "use-cqe-mode-rx": 1}
    IGB = {"rx-usecs": 3, "tx-usecs": 0}

    def setUp(self):
        self.module = load("change_nic_coalesce")

    def test_adaptive_tx_on_is_refused(self):
        with self.assertRaises(ValueError) as caught:
            self.module.require_static_tx(self.MLX5)
        self.assertIn("adaptive TX", str(caught.exception))

    def test_adaptive_tx_off_or_unreported_is_allowed(self):
        self.assertIsNone(self.module.require_static_tx(dict(self.MLX5, **{"use-adaptive-tx": 0})))
        self.assertIsNone(self.module.require_static_tx({"tx-max-frames": 8}))

    def test_malformed_adaptive_flag_is_refused(self):
        for bad in (2, "1", True, -1):
            with self.assertRaises(ValueError):
                self.module.require_static_tx({"tx-max-frames": 1, "use-adaptive-tx": bad})

    def test_driver_without_tx_max_frames_reports_none_so_it_is_refused_unsupported(self):
        self.assertIsNone(self.module.tx_frames(self.IGB))
        self.assertEqual(self.module.tx_frames(self.MLX5), 128)


class RssFlow(unittest.TestCase):
    def run_main(self, eth, preset="rotated"):
        module = load("change_nic_rss")
        sysfs = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, sysfs)
        os.makedirs(sysfs + "/tune0")
        with open(sysfs + "/tune0/address", "w") as handle:
            handle.write("02:00:00:00:00:01\n")
        module.SYSFS = sysfs + "/"
        events = []
        policy = {"interface": "*", "mac": "*", "driver": "*", "allow_runtime_tuning": True}
        module.estus_runtime.request = lambda: [{"interface": "tune0", "preset": preset}, policy]
        module.estus_runtime.mutation_started = lambda: events.append("mutation_started")
        module.estus_runtime.receipt = lambda doc: events.append(doc)
        out = io.StringIO()
        code = None
        with mock.patch.dict(sys.modules, {"estus_ethtool": eth}), \
                mock.patch.object(module.os, "geteuid", lambda: 0), \
                contextlib.redirect_stdout(out):
            try:
                module.main()
            except SystemExit as exit_:
                code = exit_.code
        return module, events, code, out.getvalue()

    def test_kernel_without_netlink_rss_uses_the_ioctl_for_both_directions(self):
        eth = FakeEth(load("change_nic_rss").PRESETS["standard"])
        module, events, code, _ = self.run_main(eth)
        self.assertIsNone(code)
        self.assertEqual([call[0] for call in eth.calls], ["rxfh_get", "rxfh_set", "rxfh_get"])
        self.assertEqual(eth.calls[1][1:], (module.PRESETS["rotated"], None))
        self.assertEqual(events[0], "mutation_started")
        receipt = events[1]
        self.assertTrue(receipt["changed"] and receipt["verified"] and receipt["structured"], receipt)
        self.assertEqual(receipt["after"], module.summary(module.PRESETS["rotated"]))
        self.assertNotEqual(receipt["before"], receipt["after"])

    def test_netlink_rss_is_preferred_when_advertised(self):
        standard = load("change_nic_rss").PRESETS["standard"]
        eth = FakeEth(standard, netlink={"rss-get", "rss-set"})
        module, events, code, _ = self.run_main(eth, "standard")
        self.assertEqual([call[0] for call in eth.calls], ["get", "set", "get"])
        self.assertEqual(eth.calls[1][1:], ("rss", {"hkey": standard}))
        self.assertFalse(events[1]["changed"])

    def test_netlink_read_with_ioctl_write_when_rss_set_is_missing(self):
        eth = FakeEth(load("change_nic_rss").PRESETS["standard"], netlink={"rss-get"})
        self.run_main(eth)
        self.assertEqual([call[0] for call in eth.calls], ["get", "rxfh_set", "get"])

    def test_device_without_a_key_is_refused_before_mutation(self):
        eth = FakeEth(b"", hkey_visible=False)
        _, events, code, out = self.run_main(eth)
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out), {"estus_error": {"code": "unsupported_platform"}})
        self.assertEqual(events, [])
        self.assertEqual([call[0] for call in eth.calls], ["rxfh_get"])

    def test_driver_without_rss_is_refused_before_mutation(self):
        eth = FakeEth(b"", get_error=FakeEth.Unsupported)
        _, events, code, out = self.run_main(eth)
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out), {"estus_error": {"code": "unsupported_platform"}})
        self.assertEqual(events, [])


# Runs inside the private namespace: each collector's main() against the veth pair.
PROBE = """
import contextlib, importlib.util, io, json, os, sys, tempfile, types
libraries, root = sys.argv[1], sys.argv[2]
sys.path.insert(0, libraries)
sysfs = tempfile.mkdtemp()
os.makedirs(sysfs + '/estusa')
with open(sysfs + '/estusa/address', 'w') as f: f.write('02:00:00:00:00:01\\n')
with open(sysfs + '/estusa/flags', 'w') as f: f.write('0x1002\\n')
def run(tool, request):
    runtime = types.ModuleType('estus_runtime')
    events = []
    runtime.request = lambda: request
    runtime.mutation_started = lambda: events.append('mutation_started')
    runtime.receipt = lambda doc: events.append(doc)
    sys.modules['estus_runtime'] = runtime
    spec = importlib.util.spec_from_file_location('c_' + tool, root + '/catalog/payloads/' + tool + '/collector.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.SYSFS = sysfs + '/'
    out = io.StringIO()
    exit_code = None
    with contextlib.redirect_stdout(out):
        try:
            module.main()
        except SystemExit as error:
            exit_code = error.code
        except Exception as error:
            exit_code = type(error).__name__
    return {'events': events, 'stdout': out.getvalue(), 'exit': exit_code}
policy = {'interface': '*', 'mac': '*', 'driver': 'veth', 'allow_runtime_tuning': True}
out = {}
out['channels'] = run('change_nic_channels', [{'interface': 'estusa', 'rx': 2, 'tx': 2}, policy])
out['channels_again'] = run('change_nic_channels', [{'interface': 'estusa', 'rx': 2, 'tx': 2}, policy])
out['channels_combined'] = run('change_nic_channels', [{'interface': 'estusa', 'combined': 1}, policy])
out['channels_over'] = run('change_nic_channels', [{'interface': 'estusa', 'rx': 100, 'tx': 100}, dict(policy)])
out['rings'] = run('change_nic_rings', [{'interface': 'estusa', 'rx': 64}, policy])
out['coalesce'] = run('change_nic_coalesce', [{'interface': 'estusa', 'tx_frames': 0}, policy])
out['rss'] = run('change_nic_rss', [{'interface': 'estusa', 'preset': 'rotated'}, policy])
print(json.dumps(out))
"""


def veth_namespace_available():
    if not LINUX or not shutil.which("unshare") or not shutil.which("ip"):
        return False
    return subprocess.run(["unshare", "-rn", "true"], capture_output=True).returncode == 0


@unittest.skipUnless(veth_namespace_available(), "needs unshare -rn and ip")
class Veth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        script = (
            "ip link add estusa numtxqueues 4 numrxqueues 4 type veth peer name estusb "
            "numtxqueues 4 numrxqueues 4 && ip link set estusa up && "
            'exec "$0" -I -c "$1" "$2" "$3"'
        )
        result = subprocess.run(
            ["unshare", "-rn", "sh", "-c", script, sys.executable, PROBE, str(LIBRARIES), str(ROOT)],
            capture_output=True, text=True, timeout=90,
        )
        if result.returncode != 0:
            raise AssertionError(result.stderr)
        cls.seen = json.loads(result.stdout)

    def test_channels_change_over_netlink_and_verify(self):
        run = self.seen["channels"]
        self.assertIsNone(run["exit"], run)
        self.assertEqual(run["events"][0], "mutation_started")
        receipt = run["events"][1]
        self.assertEqual(receipt["after"], {"rx": 2, "tx": 2})
        self.assertTrue(receipt["changed"] and receipt["verified"] and receipt["structured"], receipt)
        self.assertEqual(set(receipt["before"]), {"rx", "tx"})

    def test_channels_already_current_reports_unchanged(self):
        receipt = self.seen["channels_again"]["events"][-1]
        self.assertFalse(receipt["changed"], receipt)

    def test_unreported_axis_and_values_over_maximum_are_refused_before_mutation(self):
        for name in ("channels_combined", "channels_over"):
            run = self.seen[name]
            self.assertNotIn("mutation_started", run["events"], run)
            self.assertEqual(run["exit"], "ValueError", run)

    def test_unsupported_drivers_are_refused_before_mutation(self):
        for name in ("rings", "coalesce", "rss"):
            run = self.seen[name]
            self.assertEqual(run["exit"], 1, run)
            self.assertEqual(json.loads(run["stdout"]), {"estus_error": {"code": "unsupported_platform"}})
            self.assertEqual(run["events"], [], run)


if __name__ == "__main__":
    unittest.main()
