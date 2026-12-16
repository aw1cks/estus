"""Tests for the estus_ethtool library. Stdlib only; no kernel needed.

    python3 -I -m unittest discover -s src/native_payload -p 'test_ethtool.py' -v
"""

import ctypes
import errno
import os
import pathlib
import socket
import struct
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "libraries"))

import estus_ethtool as eth  # noqa: E402
import estus_ynl  # noqa: E402

FAMILY_ID = 28
NESTED = 0x8000


def attr(kind, payload=b"", nested=False):
    length = 4 + len(payload)
    return (struct.pack("HH", length, kind | (NESTED if nested else 0)) + payload
            + b"\x00" * ((4 - length % 4) % 4))


def u32(kind, value):
    return attr(kind, struct.pack("I", value))


def strz(kind, text):
    return attr(kind, text.encode() + b"\x00")


def header(name="eth0"):
    return attr(1, u32(1, 2) + strz(2, name), nested=True)


def bit(index, name, value=False):
    body = u32(1, index) + strz(2, name) + (attr(3) if value else b"")
    return attr(1, body, nested=True)


def bitset_verbose(kind, size, bits):
    return attr(kind, u32(2, size) + attr(3, b"".join(bits), nested=True), nested=True)


def genl(nl_type, seq, cmd, payload):
    body = struct.pack("BBH", cmd, 1, 0) + payload
    return struct.pack("IHHII", 16 + len(body), nl_type, 0, seq, 0) + body


def ack(seq):
    body = struct.pack("i", 0) + struct.pack("IHHII", 16, 0, 5, seq, 0)
    return struct.pack("IHHII", 16 + len(body), 2, 0x100, seq, 0) + body


def error(seq, code, message=None):
    body = struct.pack("i", -code) + struct.pack("IHHII", 16, 0, 5, seq, 0)
    flags = 0
    if message:
        body += strz(1, message)
        flags = 0x200
    return struct.pack("IHHII", 16 + len(body), 2, flags, seq, 0) + body


def family_reply(family_id, commands):
    entries = b"".join(attr(i, u32(1, c) + u32(2, 6), nested=True) for i, c in enumerate(commands, 1))
    payload = strz(2, "ethtool") + attr(1, struct.pack("H", family_id)) + attr(6, entries, nested=True)
    return genl(0x10, 1, 1, payload)


class Kernel:
    """Stands in for socket.socket: answers GETFAMILY and ethtool requests."""

    def __init__(self, commands=(1, 17, 23, 29, 32), handler=None, ctrl=None):
        self.commands = commands
        self.handler = handler
        self.ctrl = ctrl
        self.sent = []
        self.replies = []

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

    def close(self):
        pass

    def send(self, data, flags=0):
        self.sent.append(data)
        _, kind, _, seq, _ = struct.unpack_from("IHHII", data)
        if kind == 0x10:
            self.replies.append(self.ctrl(seq) if self.ctrl else family_reply(FAMILY_ID, self.commands))
            return len(data)
        cmd = data[16]
        result = self.handler(cmd, data[20:])
        if isinstance(result, int):
            self.replies.append(error(seq, result))
        elif result is None:
            self.replies.append(ack(seq))
        elif isinstance(result, tuple):
            self.replies.append(error(seq, result[0], result[1]))
        else:
            self.replies.append(genl(FAMILY_ID, seq, cmd + 1, result) + ack(seq))
        return len(data)

    def recv(self, size):
        return self.replies.pop(0)


class NetlinkTest(unittest.TestCase):
    def setUp(self):
        eth._family = None
        self.addCleanup(setattr, eth, "_family", None)

    def run_get(self, kernel, *args, **kwargs):
        with mock.patch.object(socket, "socket", kernel), \
                mock.patch.object(socket, "AF_NETLINK", 16, create=True):
            return eth.get(*args, **kwargs)

    def test_request_bytes(self):
        kernel = Kernel(handler=lambda cmd, payload: u32(9, 0))
        self.run_get(kernel, "fec", "eth0")
        sent = kernel.sent[-1]
        _, _, _, seq, _ = struct.unpack_from("IHHII", sent)
        body = struct.pack("BBH", 29, 1, 0) + attr(1, strz(2, "eth0"), nested=True)
        want = struct.pack("IHHII", 16 + len(body), FAMILY_ID, 1 | 4, seq, 0) + body
        self.assertEqual(sent, want)
        # The ethtool family is resolved by name with one targeted request.
        self.assertEqual(sent_cmd(kernel.sent[0]), 3)
        self.assertIn(b"ethtool\x00", kernel.sent[0])

    def test_channels_and_flags_request(self):
        seen = []

        def handler(cmd, payload):
            seen.append((cmd, payload))
            return attr(1, u32(1, 2) + strz(2, "eth0"), nested=True) + u32(5, 8) + u32(9, 4)

        reply = self.run_get(Kernel(handler=handler), "channels", 2, flags=("compact-bitsets",))
        self.assertEqual(seen[0][0], 17)
        self.assertEqual(seen[0][1], attr(1, u32(1, 2) + u32(3, 1), nested=True))
        self.assertEqual(reply, {"combined-max": 8, "combined-count": 4})

    def test_fec_verbose_bitset_and_unknown_attribute(self):
        modes = bitset_verbose(2, 121, [bit(49, "None"), bit(50, "RS", True), bit(51, "BaseR")])
        payload = header() + modes + attr(3, b"\x00") + u32(4, 50) + attr(99, b"\x01\x02")
        reply = self.run_get(Kernel(handler=lambda c, p: payload), "fec-get", "eth0")
        self.assertEqual(reply, {
            "modes": ["RS"], "auto": 0, "active": 50, "UnknownAttr(99)": b"\x01\x02"})
        self.assertEqual(reply["modes"].mask, ["None", "RS", "BaseR"])
        self.assertEqual(reply["modes"].size, 121)

    def test_eee_compact_bitset(self):
        ours = attr(2, u32(2, 8) + attr(4, struct.pack("=I", 0b101)) + attr(5, struct.pack("=I", 0xFF)),
                    nested=True)
        payload = header() + ours + attr(4, b"\x01") + attr(5, b"\x01") + attr(6, b"\x00") + u32(7, 17)
        reply = self.run_get(Kernel(handler=lambda c, p: payload), "eee", "eth0")
        self.assertEqual(reply["modes-ours"], ["bit0", "bit2"])
        self.assertEqual(reply["modes-ours"].mask, ["bit%d" % i for i in range(8)])
        self.assertEqual((reply["active"], reply["tx-lpi-timer"]), (1, 17))

    def test_nomask_bitset(self):
        bits = eth._bits({"nomask": True, "size": 64, "bits": {"bit": [{"index": 3, "name": "x"}, {"index": 4}]}})
        self.assertEqual(list(bits), ["x", "bit4"])
        self.assertIsNone(bits.mask)

    def test_errors_carry_errno_and_extack(self):
        cases = [
            (errno.EOPNOTSUPP, eth.Unsupported), (errno.EPERM, eth.PermissionDenied),
            (errno.EACCES, eth.PermissionDenied), (errno.ENODEV, eth.NotFound),
            (errno.EINVAL, eth.EthtoolError),
        ]
        for code, cls in cases:
            with self.assertRaises(cls) as ctx:
                self.run_get(Kernel(handler=lambda c, p, code=code: (code, "driver says no")), "fec", "eth0")
            self.assertIs(type(ctx.exception), cls)
            self.assertEqual(ctx.exception.errno, code)
            self.assertEqual(ctx.exception.extack, {"msg": "driver says no"})

    def test_missing_family_is_unavailable(self):
        kernel = Kernel(ctrl=lambda seq: error(seq, errno.ENOENT))
        with self.assertRaises(eth.Unavailable):
            self.run_get(kernel, "fec", "eth0")

    def test_missing_command_is_unavailable_without_asking_the_driver(self):
        kernel = Kernel(commands=(1, 17), handler=lambda c, p: self.fail("request sent"))
        with self.assertRaises(eth.Unavailable):
            self.run_get(kernel, "fec", "eth0")
        self.assertEqual(len(kernel.sent), 1)

    def test_no_netlink_sockets_is_unavailable(self):
        def refuse(*args):
            raise OSError(97, "Address family not supported")

        with mock.patch.object(socket, "socket", refuse), \
                mock.patch.object(socket, "AF_NETLINK", 16, create=True):
            with self.assertRaises(eth.Unavailable):
                eth.get("fec", "eth0")

    def test_malformed_reply_is_an_ethtool_error(self):
        kernel = Kernel(handler=lambda c, p: b"\x00\x00\x00\x00")
        with self.assertRaises(eth.EthtoolError):
            self.run_get(kernel, "fec", "eth0")

    def test_bad_arguments(self):
        for name in ("", "x" * 16, "e\x00", 0, True, 1.5):
            with self.assertRaises(ValueError):
                eth._header(name, (), None)
        with self.assertRaises(ValueError):
            self.run_get(Kernel(), "no-such-op", "eth0")

    def test_bitset_encoding(self):
        self.assertEqual(
            eth.bitset(on=["a", 5], off=["b"]),
            {"bits": {"bit": [{"name": "a", "value": True}, {"index": 5, "value": True}, {"name": "b"}]}})
        self.assertEqual(eth.bitset(on=["a"], nomask=True),
                         {"bits": {"bit": [{"name": "a", "value": True}]}, "nomask": True})

    def test_set_encodes_nested_bitset(self):
        seen = []

        def handler(cmd, payload):
            seen.append((cmd, payload))
            return None

        kernel = Kernel(commands=(30,), handler=handler)
        with mock.patch.object(socket, "socket", kernel), \
                mock.patch.object(socket, "AF_NETLINK", 16, create=True):
            self.assertIsNone(eth.set("fec", "eth0", {"modes": eth.bitset(on=["RS"]), "auto": 0}))
        self.assertEqual(seen[0][0], 30)
        want = (attr(1, strz(2, "eth0"), nested=True)
                + attr(2, attr(3, attr(1, strz(2, "RS") + attr(3), nested=True), nested=True), nested=True)
                + attr(3, b"\x00"))
        self.assertEqual(seen[0][1], want)

    def test_vendored_ynl_decodes_garbage_lengths_safely(self):
        with self.assertRaises(Exception):
            estus_ynl.NlAttrs(struct.pack("HH", 0, 1) + b"\x00" * 4)
        with self.assertRaises(Exception):
            estus_ynl.NlMsgs(struct.pack("IHHII", 0, 0, 0, 0, 0))


def sent_cmd(message):
    return message[16]


class IoctlTest(unittest.TestCase):
    NAMES = [b"rx", b"tx", b"rx"]
    VALUES = [5, 6, 7]

    def fake(self, fd, request, arg):
        self.assertEqual(request, eth.SIOCETHTOOL)
        name, ptr = struct.unpack_from("16sP", arg)
        self.assertEqual(name.rstrip(b"\x00"), b"eth0")
        cmd = ctypes.c_uint32.from_address(ptr).value
        if cmd == 0x03:
            data = eth._DRVINFO.pack(3, b"e1000", b"1.0", b"fw 2", b"0000:00:03.0", b"", b"", 0, 3, 0, 0, 0)
        elif cmd == 0x37:
            data = struct.pack("=IIQI", 0x37, 0, 2, len(self.NAMES))
        elif cmd == 0x1B:
            data = struct.pack("=III", 0x1B, 1, len(self.NAMES)) + b"".join(
                n.ljust(32, b"\x00") for n in self.NAMES)
        elif cmd == 0x1D:
            data = struct.pack("=II%dQ" % len(self.VALUES), 0x1D, len(self.VALUES), *self.VALUES)
        else:
            raise OSError(errno.EOPNOTSUPP, "unsupported")
        ctypes.memmove(ptr, data, len(data))

    def test_drvinfo(self):
        with mock.patch.object(eth, "_fcntl_ioctl", self.fake):
            info = eth.drvinfo("eth0")
        self.assertEqual(info["driver"], "e1000")
        self.assertEqual(info["fw-version"], "fw 2")
        self.assertEqual(info["bus-info"], "0000:00:03.0")
        self.assertEqual(info["n-stats"], 3)

    def test_driver_stats(self):
        with mock.patch.object(eth, "_fcntl_ioctl", self.fake):
            self.assertEqual(eth.driver_stats("eth0"), {"rx": 5, "tx": 6, "rx#2": 7})

    def test_stat_count_falls_back_to_drvinfo(self):
        real = self.fake

        def fake(fd, request, arg):
            if ctypes.c_uint32.from_address(struct.unpack_from("16sP", arg)[1]).value == 0x37:
                raise OSError(errno.EOPNOTSUPP, "unsupported")
            return real(fd, request, arg)

        with mock.patch.object(eth, "_fcntl_ioctl", fake):
            self.assertEqual(eth._stat_count("eth0"), 3)

    def test_ioctl_errors_are_classified(self):
        def refuse(fd, request, arg):
            raise OSError(19, "No such device")

        with mock.patch.object(eth, "_fcntl_ioctl", refuse):
            with self.assertRaises(eth.NotFound):
                eth.drvinfo("eth0")

    def test_struct_sizes_match_the_kernel_abi(self):
        self.assertEqual(eth._DRVINFO.size, 196)


class FakeRxfh:
    """SIOCETHTOOL GRSSH/SRSSH as net/ethtool/ioctl.c handles them (reserved fields must be 0)."""

    HEADER = 24

    def __init__(self, indir=(0, 1, 0, 1), key=bytes(range(40)), hfunc=1, supported=True):
        self.indir = list(indir)
        self.key = bytearray(key)
        self.hfunc = hfunc
        self.supported = supported
        self.calls = []

    def __call__(self, fd, request, arg):
        assert request == eth.SIOCETHTOOL
        name, ptr = struct.unpack_from("16sP", arg)
        assert name.rstrip(b"\x00") == b"eth0"
        header = ctypes.string_at(ptr, self.HEADER)
        cmd, context, indir_size, key_size, hfunc, xfrm, r0, r1, rsvd32 = struct.unpack("=IIIIBBBBI", header)
        self.calls.append((cmd, context, indir_size, key_size, hfunc, xfrm))
        if not self.supported:
            raise OSError(errno.EOPNOTSUPP, "unsupported")
        if (r0, r1, rsvd32, context) != (0, 0, 0, 0):
            raise OSError(errno.EINVAL, "reserved")
        if cmd == eth._ETHTOOL_GRSSH:
            ctypes.memmove(ptr + 8, struct.pack("=II", len(self.indir), len(self.key)), 8)
            if indir_size not in (0, len(self.indir)) or key_size not in (0, len(self.key)):
                raise OSError(errno.EINVAL, "size")
            ctypes.memmove(ptr + 16, struct.pack("B", self.hfunc), 1)
            body = struct.pack("=%dI" % indir_size, *self.indir) if indir_size else b""
            body += bytes(self.key) if key_size else b""
            ctypes.memmove(ptr + self.HEADER, body, len(body))
        elif cmd == eth._ETHTOOL_SRSSH:
            if indir_size not in (0, eth.ETH_RXFH_INDIR_NO_CHANGE, len(self.indir)) or key_size not in (0, len(self.key)):
                raise OSError(errno.EINVAL, "size")
            if indir_size == eth.ETH_RXFH_INDIR_NO_CHANGE and key_size == 0 and hfunc == 0:
                raise OSError(errno.EINVAL, "nothing to change")
            offset = self.HEADER
            if indir_size not in (0, eth.ETH_RXFH_INDIR_NO_CHANGE):
                self.indir = list(struct.unpack("=%dI" % indir_size, ctypes.string_at(ptr + offset, indir_size * 4)))
            if indir_size != eth.ETH_RXFH_INDIR_NO_CHANGE:
                offset += len(self.indir) * 4
            if key_size:
                self.key = bytearray(ctypes.string_at(ptr + offset, key_size))
        else:
            raise OSError(errno.EOPNOTSUPP, "unsupported")


class RxfhTest(unittest.TestCase):
    def test_header_layout_matches_struct_ethtool_rxfh(self):
        self.assertEqual(eth._RXFH.size, 24)
        self.assertEqual(eth._RXFH.pack(0x46, 0, 4, 40, 1, 2, 0), struct.pack(
            "=IIIIBBBBI", 0x46, 0, 4, 40, 1, 2, 0, 0, 0))
        self.assertEqual((eth._ETHTOOL_GRSSH, eth._ETHTOOL_SRSSH), (0x46, 0x47))

    def test_get_asks_for_the_sizes_then_the_data(self):
        fake = FakeRxfh()
        with mock.patch.object(eth, "_fcntl_ioctl", fake):
            result = eth.rxfh_get("eth0")
        self.assertEqual(result, {"indir": [0, 1, 0, 1], "hkey": bytes(range(40)), "hfunc": 1})
        self.assertEqual([call[:4] for call in fake.calls],
                         [(0x46, 0, 0, 0), (0x46, 0, 4, 40)])

    def test_get_without_a_table_or_key_is_one_call(self):
        fake = FakeRxfh(indir=(), key=b"", hfunc=0)
        with mock.patch.object(eth, "_fcntl_ioctl", fake):
            self.assertEqual(eth.rxfh_get("eth0"), {"indir": [], "hkey": b"", "hfunc": 0})
        self.assertEqual(len(fake.calls), 1)

    def test_get_key_only_device(self):
        fake = FakeRxfh(indir=())
        with mock.patch.object(eth, "_fcntl_ioctl", fake):
            self.assertEqual(eth.rxfh_get("eth0")["hkey"], bytes(range(40)))

    def test_get_refuses_unbounded_sizes(self):
        def huge(fd, request, arg):
            name, ptr = struct.unpack_from("16sP", arg)
            ctypes.memmove(ptr + 8, struct.pack("=II", 1 << 20, 40), 8)

        with mock.patch.object(eth, "_fcntl_ioctl", huge):
            with self.assertRaises(eth.EthtoolError):
                eth.rxfh_get("eth0")

    def test_set_key_only_leaves_the_table_and_function(self):
        fake = FakeRxfh()
        key = bytes(range(100, 140))
        with mock.patch.object(eth, "_fcntl_ioctl", fake):
            eth.rxfh_set("eth0", hkey=key)
        self.assertEqual(bytes(fake.key), key)
        self.assertEqual(fake.indir, [0, 1, 0, 1])
        self.assertEqual(fake.calls, [(0x47, 0, eth.ETH_RXFH_INDIR_NO_CHANGE, 40, 0, 0)])

    def test_set_table_only_and_both(self):
        fake = FakeRxfh()
        with mock.patch.object(eth, "_fcntl_ioctl", fake):
            eth.rxfh_set("eth0", indir=[1, 1, 0, 0])
            self.assertEqual((fake.indir, bytes(fake.key)), ([1, 1, 0, 0], bytes(range(40))))
            eth.rxfh_set("eth0", indir=[0, 0, 1, 1], hkey=bytes(40))
        self.assertEqual((fake.indir, bytes(fake.key)), ([0, 0, 1, 1], bytes(40)))
        self.assertEqual(fake.calls[0][2:4], (4, 0))
        self.assertEqual(fake.calls[1][2:4], (4, 40))

    def test_set_rejects_bad_input_before_any_ioctl(self):
        fake = FakeRxfh()
        bad = [{}, {"hkey": b""}, {"hkey": "text"}, {"hkey": bytes(257)}, {"indir": []},
               {"indir": [True]}, {"indir": [-1]}, {"indir": [1 << 32]}, {"indir": "01"}]
        with mock.patch.object(eth, "_fcntl_ioctl", fake):
            for kwargs in bad:
                with self.assertRaises(ValueError, msg=kwargs):
                    eth.rxfh_set("eth0", **kwargs)
        self.assertEqual(fake.calls, [])

    def test_errno_becomes_typed_exceptions(self):
        with mock.patch.object(eth, "_fcntl_ioctl", FakeRxfh(supported=False)):
            with self.assertRaises(eth.Unsupported):
                eth.rxfh_get("eth0")
            with self.assertRaises(eth.Unsupported):
                eth.rxfh_set("eth0", hkey=bytes(40))
        for code, cls in ((errno.EPERM, eth.PermissionDenied), (errno.ENODEV, eth.NotFound),
                          (errno.EINVAL, eth.EthtoolError)):
            def refuse(fd, request, arg, code=code):
                raise OSError(code, "no")

            with mock.patch.object(eth, "_fcntl_ioctl", refuse):
                with self.assertRaises(cls) as ctx:
                    eth.rxfh_set("eth0", hkey=bytes(40))
            self.assertIs(type(ctx.exception), cls)


class SupportsTest(unittest.TestCase):
    def setUp(self):
        eth._family = None
        self.addCleanup(setattr, eth, "_family", None)

    def supports(self, kernel, op, **kwargs):
        with mock.patch.object(socket, "socket", kernel), \
                mock.patch.object(socket, "AF_NETLINK", 16, create=True):
            return eth.supports(op, **kwargs)

    def test_advertised_commands_only(self):
        # 1 strset-get, 17 channels-get, 18 channels-set is not advertised.
        kernel = Kernel(commands=(1, 17), handler=lambda c, p: self.fail("request sent"))
        self.assertTrue(self.supports(kernel, "channels-get"))
        self.assertFalse(self.supports(kernel, "channels-set"))
        self.assertFalse(self.supports(kernel, "no-such-op"))
        kernel = Kernel(commands=(18,))
        eth._family = None
        self.assertTrue(self.supports(kernel, "channels-set"))

    def test_the_family_is_asked_once_per_process(self):
        kernel = Kernel(commands=(18, 48))
        self.assertTrue(self.supports(kernel, "channels-set"))
        self.assertTrue(self.supports(kernel, "rss-set"))
        self.assertFalse(self.supports(kernel, "rings-set"))
        self.assertEqual(len(kernel.sent), 1)

    def test_missing_family_or_netlink_is_false(self):
        kernel = Kernel(ctrl=lambda seq: error(seq, errno.ENOENT))
        self.assertFalse(self.supports(kernel, "channels-set"))

        def refuse(*args):
            raise OSError(97, "Address family not supported")

        self.assertFalse(self.supports(refuse, "channels-set"))
        # No AF_NETLINK attribute at all (a Python built without it).
        with mock.patch.object(eth, "socket", types.SimpleNamespace(socket=refuse)):
            self.assertFalse(eth.supports("channels-set"))

    def test_invalid_operation_names_raise(self):
        for op in ("", None, 3):
            with self.assertRaises(ValueError):
                eth.supports(op)


class RawTextTest(unittest.TestCase):
    def run_text(self, result):
        calls = []

        def run_bounded(argv, timeout, max_bytes, accepted):
            calls.append((argv, accepted))
            return result

        runtime = types.ModuleType("estus_runtime")
        runtime.run_bounded = run_bounded
        with mock.patch.dict(sys.modules, {"estus_runtime": runtime}), \
                mock.patch.dict(os.environ, {"ESTUS_EXEC_ETHTOOL": "/usr/sbin/ethtool"}):
            return calls, eth.raw_text(["--show-fec", "eth0"])

    def test_success(self):
        calls, text = self.run_text({"returncode": 0, "timed_out": False, "stdout": "FEC\n", "stderr": ""})
        self.assertEqual(text, "FEC\n")
        self.assertEqual(calls[0][0], ["/usr/sbin/ethtool", "--show-fec", "eth0"])

    def test_not_supported(self):
        with self.assertRaises(eth.Unsupported):
            self.run_text({"returncode": 1, "timed_out": False, "stdout": "",
                           "stderr": "netlink error: Operation not supported"})

    def test_no_executable(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(eth.Unavailable):
                eth.raw_text(["-i", "eth0"])


if __name__ == "__main__":
    unittest.main()
