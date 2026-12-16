"""Live-kernel tests for the estus_ethtool library. Linux only; skipped elsewhere.

They talk to the running kernel's ethtool netlink family and SIOCETHTOOL ioctl:
`lo` exists in every network namespace, and a veth pair (created in a private
user and network namespace when `unshare` and `ip` are available) covers a real
driver with channels, link modes, driver info and driver statistics.

    python3 -I -m unittest discover -s src/native_payload -p 'test_ethtool_kernel.py' -v
"""

import json
import pathlib
import shutil
import socket
import subprocess
import sys
import unittest

LIBRARIES = pathlib.Path(__file__).resolve().parent / "libraries"
sys.path.insert(0, str(LIBRARIES))

LINUX = sys.platform.startswith("linux") and hasattr(socket, "AF_NETLINK")

if LINUX:
    import estus_ethtool as eth  # noqa: E402


@unittest.skipUnless(LINUX, "needs a Linux kernel")
class Loopback(unittest.TestCase):
    def test_link_state_and_features_decode(self):
        state = eth.get("linkstate", "lo")
        self.assertEqual(state.get("link"), 1, state)
        features = eth.get("features", "lo")
        self.assertIsInstance(features["active"], eth.Bits)
        self.assertIn("loopback", features["active"])

    def test_global_link_mode_names(self):
        names = eth.strset("lo", eth.ETH_SS_LINK_MODES)
        self.assertIn("1000baseT/Full", names)

    def test_errors_are_typed(self):
        with self.assertRaises(eth.Unsupported):
            eth.get("rings", "lo")
        with self.assertRaises(eth.NotFound):
            eth.get("linkstate", "estusnope0")

    def test_family_advertises_the_channels_commands(self):
        self.assertIs(eth.supports("channels-get"), True)
        self.assertIs(eth.supports("channels-set"), True)
        self.assertIs(eth.supports("no-such-op"), False)

    def test_loopback_has_no_rss_to_read(self):
        with self.assertRaises(eth.Unsupported):
            eth.rxfh_get("lo")
        with self.assertRaises(eth.NotFound):
            eth.rxfh_get("estusnope0")


# Runs inside the private namespace: one JSON document of observations.
VETH_PROBE = """
import json, sys
sys.path.insert(0, sys.argv[1])
import estus_ethtool as eth
out = {}
out['channels'] = eth.get('channels', 'estusa')
out['linkmodes_speed'] = eth.get('linkmodes', 'estusa').get('speed')
out['drvinfo'] = eth.drvinfo('estusa')
out['stats'] = sorted(eth.driver_stats('estusa'))[:8]
out['features'] = list(eth.get('features', 'estusa')['active'])
out['supports'] = eth.supports('channels-set')
for name, call in (('rxfh_get', lambda: eth.rxfh_get('estusa')),
                   ('rxfh_set', lambda: eth.rxfh_set('estusa', hkey=bytes(40)))):
    try:
        call()
        out[name] = 'ok'
    except eth.EthtoolError as exc:
        out[name] = type(exc).__name__
print(json.dumps(out))
"""


def veth_namespace_available():
    if not LINUX or not shutil.which("unshare") or not shutil.which("ip"):
        return False
    probe = subprocess.run(["unshare", "-rn", "true"], capture_output=True)
    return probe.returncode == 0


@unittest.skipUnless(veth_namespace_available(), "needs unshare -rn and ip")
class Veth(unittest.TestCase):
    def test_veth_driver_through_netlink_and_ioctl(self):
        script = (
            "ip link add estusa type veth peer name estusb && ip link set estusa up && "
            'exec "$0" -I -c "$1" "$2"'
        )
        result = subprocess.run(
            ["unshare", "-rn", "sh", "-c", script, sys.executable, VETH_PROBE, str(LIBRARIES)],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        seen = json.loads(result.stdout)
        self.assertGreaterEqual(seen["channels"].get("rx-max", 0), 1, seen)
        self.assertEqual(seen["drvinfo"]["driver"], "veth", seen)
        self.assertIn("peer_ifindex", seen["stats"], seen)
        self.assertIsInstance(seen["linkmodes_speed"], int, seen)
        self.assertTrue(seen["features"], seen)
        self.assertIs(seen["supports"], True, seen)
        # veth implements neither get_rxfh nor set_rxfh: typed Unsupported, not a crash.
        self.assertEqual(seen["rxfh_get"], "Unsupported", seen)
        self.assertEqual(seen["rxfh_set"], "Unsupported", seen)


if __name__ == "__main__":
    unittest.main()
