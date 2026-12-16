"""Replay recorded kernel netlink replies through the estus_ethtool decode path.

The corpus in testdata/ethtool/ holds raw ethtool-netlink frames captured from
real servers (see testdata/ethtool/README.md): the request the library sent,
the datagrams the kernel answered with, and the decoded result. This test feeds
the recorded replies to `estus_ethtool.get` through a fake AF_NETLINK socket
and checks that the library still sends the same bytes and decodes the same
result. Stdlib only; no kernel needed, so it runs on Linux and macOS.

    python3 -I -m unittest discover -s src/native_payload -p 'test_ethtool_replay.py' -v
"""

import copy
import json
import pathlib
import socket
import struct
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "libraries"))

import estus_ethtool as eth  # noqa: E402
import estus_ethtool_spec  # noqa: E402
import estus_ynl  # noqa: E402

CORPUS = pathlib.Path(__file__).resolve().parent / "testdata" / "ethtool"
NLMSG_ERROR = 2
GENL_ID_CTRL = 0x10
CTRL_CMD_GETFAMILY = 3
NESTED = 0x8000
# The recorded errnos are Linux numbers; macOS numbers them differently (95 is
# EMULTIHOP there), so classify them with Linux's table on every host.
LINUX_ERRNO = types.SimpleNamespace(
    EPERM=1, ENOENT=2, EACCES=13, ENODEV=19, ETIMEDOUT=110, EOPNOTSUPP=95)
# The read operations the corpus must keep covering.
READ_OPS = {
    "linkinfo", "linkmodes", "linkstate", "features", "rings", "channels", "coalesce",
    "pause", "eee", "fec", "stats", "rss", "module-eeprom",
}


def attr(kind, payload=b"", nested=False):
    length = 4 + len(payload)
    return (struct.pack("HH", length, kind | (NESTED if nested else 0)) + payload
            + b"\x00" * ((4 - length % 4) % 4))


def all_commands():
    numbers = set()
    for op in estus_ethtool_spec.SPEC["operations"]["list"]:
        for mode in ("do", "dump"):
            request = (op.get(mode) or {}).get("request") or {}
            if "value" in request:
                numbers.add(request["value"])
    return sorted(numbers)


def family_reply(seq, family_id):
    ops = b"".join(
        attr(index, attr(1, struct.pack("I", cmd)) + attr(2, struct.pack("I", 6)), nested=True)
        for index, cmd in enumerate(all_commands(), 1))
    payload = (attr(2, b"ethtool\x00") + attr(1, struct.pack("H", family_id))
               + attr(6, ops, nested=True))
    body = struct.pack("BBH", 1, 1, 0) + payload
    return struct.pack("IHHII", 16 + len(body), GENL_ID_CTRL, 0, seq, 0) + body


def seq_zeroed(frame):
    return frame[:8] + b"\x00\x00\x00\x00" + frame[12:]


def with_seq(frame, seq):
    return frame[:8] + struct.pack("I", seq) + frame[12:]


def frame_type(frame):
    return struct.unpack_from("H", frame, 4)[0]


def answer_groups(replies):
    """Split recorded datagrams into one group per request.

    The kernel ends every reply with an NLMSG_ERROR message (the ack or the
    error itself); the datagrams were recorded one per recv().
    """
    groups = []
    current = []
    for hexed in replies:
        frame = bytes.fromhex(hexed)
        current.append(frame)
        if frame_type(frame) == NLMSG_ERROR:
            groups.append(current)
            current = []
    if current:
        raise AssertionError("recorded reply does not end with NLMSG_ERROR")
    return groups


class ReplayKernel:
    """Stands in for socket.socket: answers GETFAMILY, then replays recorded replies."""

    def __init__(self, family_id, replies):
        self.family_id = family_id
        self.groups = answer_groups(replies)
        self.sent = []
        self.pending = []
        self.problems = []

    def __call__(self, *args, **kwargs):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def setsockopt(self, *args):
        pass

    def settimeout(self, value):
        pass

    def bind(self, address):
        pass

    def close(self):
        pass

    def send(self, data, flags=0):
        self.sent.append(bytes(data))
        _, kind, _, seq, _ = struct.unpack_from("IHHII", data)
        if kind == GENL_ID_CTRL:
            self.pending.append(family_reply(seq, self.family_id))
        elif self.groups:
            self.pending.extend(with_seq(frame, seq) for frame in self.groups.pop(0))
        else:
            self.problems.append("request %d has no recorded reply" % len(self.sent))
        return len(data)

    def recv(self, size, flags=0):
        if not self.pending:
            self.problems.append("read with no reply queued")
            raise socket.timeout("nothing recorded")
        return self.pending.pop(0)


def jsonable(value):
    """The corpus encoding of a decoded reply: Bits and bytes become tagged dicts."""
    if isinstance(value, eth.Bits):
        return {"__bits__": True, "set": list(value),
                "mask": None if value.mask is None else list(value.mask), "size": value.size}
    if isinstance(value, bytes):
        return {"__bytes__": value.hex()}
    if isinstance(value, dict):
        return {key: jsonable(item) for key, item in value.items()}
    if isinstance(value, list):
        return [jsonable(item) for item in value]
    return value


def load_cases():
    cases = []
    for path in sorted(CORPUS.glob("*.json")):
        cases.append((path.stem, json.loads(path.read_text(encoding="utf-8"))))
    return cases


class ReplayTest(unittest.TestCase):
    def setUp(self):
        eth._family = None
        self.addCleanup(setattr, eth, "_family", None)

    def replay(self, case, entry):
        kernel = ReplayKernel(case["family_id"], entry["replies"])
        with mock.patch.object(socket, "socket", kernel), \
                mock.patch.object(socket, "AF_NETLINK", 16, create=True), \
                mock.patch.object(eth, "errno", LINUX_ERRNO):
            try:
                return kernel, eth.get(entry["op"], case["ifname"], copy.deepcopy(entry["args"])), None
            except eth.EthtoolError as exc:
                return kernel, None, exc

    def test_corpus_replays(self):
        cases = load_cases()
        self.assertTrue(cases, "no fixtures under %s" % CORPUS)
        for name, case in cases:
            for fixture, entry in case["ops"].items():
                with self.subTest(case=name, fixture=fixture):
                    eth._family = None
                    kernel, result, error = self.replay(case, entry)
                    expect = entry["expect"]
                    if "error" in expect:
                        self.assertIsNotNone(error, "expected %s" % expect["error"])
                        self.assertIs(type(error), getattr(eth, expect["error"]))
                        self.assertEqual(error.errno, expect["errno"])
                        self.assertEqual(error.extack, expect["extack"])
                        if sys.platform.startswith("linux"):  # strerror text is per platform
                            self.assertEqual(str(error), expect["msg"])
                    else:
                        self.assertIsNone(error, "unexpected %r" % (error,))
                        self.assertEqual(jsonable(result), expect["value"])
                    self.assertEqual(kernel.problems, [])
                    self.assertEqual(kernel.pending, [])
                    self.assertEqual(kernel.groups, [], "recorded replies were not all requested")
                    # First the family probe, then exactly the recorded requests.
                    probe, requests = kernel.sent[0], kernel.sent[1:]
                    self.assertEqual(struct.unpack_from("H", probe, 4)[0], GENL_ID_CTRL)
                    self.assertEqual(probe[16], CTRL_CMD_GETFAMILY)
                    self.assertIn(b"ethtool\x00", probe)
                    self.assertEqual(
                        [seq_zeroed(frame) for frame in requests],
                        [seq_zeroed(bytes.fromhex(hexed)) for hexed in entry["requests"]])

    def test_corpus_covers_every_read_op_and_error_class(self):
        ok_ops = set()
        errors = set()
        kernels = set()
        drivers = set()
        for _, case in load_cases():
            kernels.add(case["kernel"])
            drivers.add(case["driver"].split("-")[0])
            for entry in case["ops"].values():
                if "error" in entry["expect"]:
                    errors.add((entry["op"], entry["expect"]["error"]))
                else:
                    ok_ops.add(entry["op"])
        self.assertEqual(ok_ops, READ_OPS)
        for want in (("module-eeprom", "PermissionDenied"), ("module-eeprom", "Unsupported"),
                     ("eee", "Unsupported"), ("fec", "Unsupported"), ("channels", "Unsupported")):
            self.assertIn(want, errors)
        self.assertEqual(kernels, {"6.18", "5.14-el9_3", "5.14-el9_7"})
        self.assertEqual(drivers, {"ice", "mlx5_core", "i40e", "igb", "bnxt_en", "tg3", "sfc", "exanic"})

    def test_corpus_holds_no_rss_key_material(self):
        seen = 0
        for _, case in load_cases():
            for entry in case["ops"].values():
                key = entry["expect"].get("value", {}).get("hkey")
                if key is not None:
                    seen += 1
                    self.assertEqual(set(key["__bytes__"]), {"0"})
        self.assertGreater(seen, 0)


if __name__ == "__main__":
    unittest.main()
