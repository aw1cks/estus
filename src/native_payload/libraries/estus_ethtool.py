# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read and change NIC settings through the kernel's ethtool netlink family.

Shipped to targets as the module `estus_ethtool` (with estus_nlspec, estus_ynl
and estus_ethtool_spec, see libraries/README.md). Python 3.8, standard library
only. Collectors import it and never parse `ethtool` text.

    get(op, ifname, attrs=None, *, flags=(), phy_index=None) -> dict
    set(op, ifname, attrs) -> dict | None
    bitset(on=(), off=(), nomask=False) -> dict       # request bitset helper
    strset(ifname, set_id) -> list                    # names by index
    drvinfo(ifname) -> dict                           # ETHTOOL_GDRVINFO ioctl
    driver_stats(ifname) -> dict                      # GSSET_INFO/GSTRINGS/GSTATS
    raw_text(args) -> str                             # `ethtool ARGS`, unparsed
    supports(op) -> bool                              # does the kernel family advertise op
    rxfh_get(ifname) -> dict                          # ETHTOOL_GRSSH: indir, hkey, hfunc
    rxfh_set(ifname, *, hkey=None, indir=None)        # ETHTOOL_SRSSH

`op` is 'fec' or 'fec-get' (get) / 'fec-set' (set). `ifname` is an interface
name (at most 15 ASCII characters) or an interface index. Replies are plain
dicts keyed by the kernel attribute names (hyphenated, for example
'combined-count'); the netlink header and padding attributes are dropped.
Decoded bitsets are `Bits`, a list of the names of the set bits with `.mask`
(names in the mask, or None) and `.size`; a bit the kernel did not name is
'bit<N>'. Flag-enum attributes decode to sorted lists, other enums to names
('Unknown(N)' for values newer than the spec), binary attributes stay bytes
(module-eeprom 'data', rss 'hkey') and attributes newer than the spec appear as
'UnknownAttr(N)'. 'stats' groups decode their 'stat' to {name: value}.

Failures raise EthtoolError (.errno, .extack). Unavailable: no netlink or no
ethtool family or the kernel lacks the command (nothing was asked of the
driver; fall back to raw_text). Unsupported: the driver or device lacks it
(EOPNOTSUPP). PermissionDenied: EPERM/EACCES. NotFound: ENODEV.

`supports('channels-set')` says whether the kernel advertises the command, so a
mutation can be refused before it starts (False without AF_NETLINK or the
family). rxfh_get/rxfh_set are the legacy-ioctl RSS path for kernels without the
netlink rss-get/rss-set (RHEL 9's 5.14): rxfh_get returns {'indir': [u32...],
'hkey': bytes, 'hfunc': bitmask}, rxfh_set changes the key and/or indirection
table (None leaves one unchanged; the hash function is never changed).
"""

import builtins
import errno
import os
import socket
import struct

import estus_ethtool_spec
import estus_ynl

ETH_SS_TEST = 0
ETH_SS_STATS = 1
ETH_SS_PRIV_FLAGS = 2
ETH_SS_FEATURES = 4
ETH_SS_LINK_MODES = 9
ETH_SS_WOL_MODES = 11
ETH_SS_STATS_STD = 16

_TIMEOUT = 5
_RECV_SIZE = 65536
_MAX_STATS = 65536
SIOCETHTOOL = 0x8946
_ETHTOOL_GDRVINFO = 0x03
_ETHTOOL_GSTRINGS = 0x1B
_ETHTOOL_GSTATS = 0x1D
_ETHTOOL_GSSET_INFO = 0x37
_ETHTOOL_GRSSH = 0x46
_ETHTOOL_SRSSH = 0x47
_GSTRING_LEN = 32
_DRVINFO = struct.Struct('=I32s32s32s32s32s12s5I')
# struct ethtool_rxfh header: cmd, rss_context, indir_size, key_size, hfunc,
# input_xfrm (reserved on older kernels), rsvd8[2], rsvd32; rss_config follows.
_RXFH = struct.Struct('=IIIIBB2xI')
ETH_RXFH_INDIR_NO_CHANGE = 0xFFFFFFFF
_MAX_INDIR = 65536
_MAX_HKEY = 256

_CTRL_ATTR_FAMILY_ID = 1
_CTRL_ATTR_FAMILY_NAME = 2
_CTRL_ATTR_OPS = 6
_CTRL_ATTR_OP_ID = 1

_family = None
_op_numbers = None


class EthtoolError(Exception):
    def __init__(self, message, errno=None, extack=None):
        Exception.__init__(self, message)
        self.errno = errno
        self.extack = extack or {}


class Unsupported(EthtoolError):
    pass


class PermissionDenied(EthtoolError):
    pass


class NotFound(EthtoolError):
    pass


class Unavailable(EthtoolError):
    pass


class Bits(list):
    """Names of the set bits of a decoded bitset."""

    def __init__(self, names=(), mask=None, size=0):
        list.__init__(self, names)
        self.mask = mask
        self.size = size


def _from_errno(code, message=None, extack=None):
    text = os.strerror(code) if code else 'unknown error'
    if extack and extack.get('msg'):
        text = text + ': ' + extack['msg']
    text = message or text
    if code == errno.EOPNOTSUPP:
        cls = Unsupported
    elif code in (errno.EPERM, errno.EACCES):
        cls = PermissionDenied
    elif code == errno.ENODEV:
        cls = NotFound
    else:
        cls = EthtoolError
    return cls(text, code, extack)


def _from_nl(error):
    extack = {k: v for k, v in (error.nl_msg.extack or {}).items() if k != 'unknown'}
    return _from_errno(error.error, None, extack)


def _opname(op, verb):
    if not isinstance(op, str) or not op:
        raise ValueError('invalid ethtool operation')
    return op if op.endswith('-' + verb) else op + '-' + verb


def _header(ifname, flags, phy_index):
    if isinstance(ifname, bool) or not isinstance(ifname, (str, int)):
        raise ValueError('invalid interface')
    if isinstance(ifname, int):
        if ifname <= 0:
            raise ValueError('invalid interface index')
        header = {'dev-index': ifname}
    else:
        try:
            ifname.encode('ascii')
        except UnicodeEncodeError:
            raise ValueError('invalid interface name')
        if not ifname or len(ifname) > 15 or '\x00' in ifname or '/' in ifname:
            raise ValueError('invalid interface name')
        header = {'dev-name': ifname}
    if flags:
        header['flags'] = list(flags)
    if phy_index is not None:
        header['phy-index'] = phy_index
    return header


def _parse_family(data):
    """Decode a CTRL_CMD_GETFAMILY reply into (family id, set of command ids)."""
    for msg in estus_ynl.NlMsgs(data):
        if msg.nl_type == estus_ynl.Netlink.NLMSG_ERROR:
            code = -msg.error
            if code == errno.ENOENT:
                raise Unavailable('the kernel has no ethtool netlink family', code)
            raise _from_errno(code)
        family_id = None
        ops = builtins.set()
        for attr in estus_ynl.NlAttrs(estus_ynl.GenlMsg(msg).raw):
            if attr.type == _CTRL_ATTR_FAMILY_ID:
                family_id = attr.as_scalar('u16')
            elif attr.type == _CTRL_ATTR_OPS:
                for entry in estus_ynl.NlAttrs(attr.raw):
                    for field in estus_ynl.NlAttrs(entry.raw):
                        if field.type == _CTRL_ATTR_OP_ID:
                            ops.add(field.as_scalar('u32'))
        if family_id is None:
            raise EthtoolError('malformed family reply')
        return family_id, frozenset(ops)
    raise EthtoolError('empty family reply')


def _getfamily(timeout):
    global _family
    if _family is not None:
        return _family
    nl = estus_ynl.Netlink
    try:
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, nl.NETLINK_GENERIC)
    except (AttributeError, OSError) as exc:
        raise Unavailable('netlink sockets are not available: ' + str(exc))
    with sock:
        sock.settimeout(timeout)
        name = b'ethtool\x00'
        attr = struct.pack('HH', 4 + len(name), _CTRL_ATTR_FAMILY_NAME) + name
        msg = estus_ynl._genl_msg(nl.GENL_ID_CTRL, nl.NLM_F_REQUEST, nl.CTRL_CMD_GETFAMILY, 1)
        try:
            sock.send(estus_ynl._genl_msg_finalize(msg + attr))
            data = sock.recv(_RECV_SIZE)
        except socket.timeout:
            raise EthtoolError('netlink request timed out', errno.ETIMEDOUT)
        except OSError as exc:
            raise _from_errno(exc.errno or 0, str(exc))
    _family = _parse_family(data)
    return _family


def _op_number(name):
    global _op_numbers
    if _op_numbers is None:
        numbers = {}
        for op in estus_ethtool_spec.SPEC['operations']['list']:
            request = (op.get('do') or {}).get('request') or {}
            if 'value' in request:
                numbers[op['name']] = request['value']
        _op_numbers = numbers
    return _op_numbers.get(name)


def supports(op, *, timeout=_TIMEOUT):
    """Whether the kernel's ethtool family advertises `op` (for example 'channels-set').

    False when the operation is unknown to the spec, the kernel has no ethtool
    family or this Python has no AF_NETLINK. The family is asked once per process.
    """
    if not isinstance(op, str) or not op:
        raise ValueError('invalid ethtool operation')
    number = _op_number(op)
    if number is None:
        return False
    try:
        return number in _getfamily(timeout)[1]
    except Unavailable:
        return False


def _open(timeout):
    family_id, ops = _getfamily(timeout)
    # Seeding the id skips YNL's dump of every genetlink family.
    estus_ynl.genl_family_name_to_id = {
        'ethtool': {'id': family_id, 'name': 'ethtool', 'mcast': {}}}
    try:
        fam = estus_ynl.YnlFamily(
            estus_ethtool_spec.SPEC, process_unknown=True, recv_size=_RECV_SIZE, timeout=timeout)
    except OSError as exc:
        raise _from_errno(exc.errno or 0, str(exc))
    return fam, ops


def _bits(value):
    size = value.get('size', 0)
    if 'value' in value or 'mask' in value:
        def decode(raw):
            count = len(raw) // 4
            words = struct.unpack('=%dI' % count, raw[:count * 4])
            return ['bit%d' % i for i in range(min(size, count * 32)) if words[i // 32] >> (i % 32) & 1]
        names = decode(value.get('value', b''))
        mask = decode(value['mask']) if 'mask' in value else None
        return Bits(names, mask, size)
    nomask = value.get('nomask', False)
    names = []
    mask = []
    for bit in value.get('bits', {}).get('bit', []):
        name = bit.get('name') or 'bit%d' % bit.get('index', -1)
        mask.append(name)
        if nomask or bit.get('value'):
            names.append(name)
    return Bits(names, None if nomask else mask, size)


def _clean(fam, space, value):
    attr_set = fam.attr_sets[space]
    out = {}
    for key, item in value.items():
        if key in ('pad', 'header'):
            continue
        spec = attr_set.attrs.get(key)
        nested = spec.get('nested-attributes') if spec is not None else None
        if nested == 'bitset':
            item = _bits(item)
        elif nested:
            if isinstance(item, list):
                item = [_clean(fam, nested, entry) for entry in item]
            else:
                item = _clean(fam, nested, item)
        elif isinstance(item, (builtins.set, frozenset)):
            item = sorted(item)
        out[key] = item
    return out


def _do(fam, ops, name, ifname, attrs, flags, phy_index):
    op = fam.ops.get(name)
    if op is None:
        raise ValueError('unknown ethtool operation: ' + name)
    if op.req_value not in ops:
        raise Unavailable('the kernel does not implement ' + name)
    vals = {'header': _header(ifname, flags, phy_index)}
    vals.update(attrs or {})
    try:
        reply = fam.do(name, vals)
    except estus_ynl.NlError as exc:
        raise _from_nl(exc)
    except socket.timeout:
        raise EthtoolError('netlink request timed out', errno.ETIMEDOUT)
    except OSError as exc:
        raise _from_errno(exc.errno or 0, str(exc))
    except Exception as exc:
        raise EthtoolError('malformed netlink reply: ' + str(exc))
    if reply is None:
        return None
    return _clean(fam, op.attr_set.name, reply)


def _strset(fam, ops, ifname, set_id):
    reply = _do(fam, ops, 'strset-get', ifname,
                {'stringsets': {'stringset': [{'id': set_id}]}}, (), None)
    names = {}
    count = 0
    for entry in ((reply or {}).get('stringsets') or {}).get('stringset', []):
        if entry.get('id') != set_id:
            continue
        count = entry.get('count', 0)
        for strings in entry.get('strings', []):
            for item in strings.get('string', []):
                names[item.get('index', 0)] = item.get('value', '')
    size = max([count] + [index + 1 for index in names])
    return [names.get(index, '') for index in range(size)]


def _stats(fam, ops, ifname, reply):
    cache = {}
    for group in reply.get('grp', []):
        ss_id = group.get('ss-id')
        if ss_id not in cache:
            cache[ss_id] = _strset(fam, ops, ifname, ss_id) if ss_id is not None else []
        names = cache[ss_id]
        stats = {}
        for raw in group.get('stat', []):
            attr = estus_ynl.NlAttr(raw, 0)
            stats[names[attr.type] if attr.type < len(names) and names[attr.type] else 'stat%d' % attr.type] = \
                attr.as_scalar('u64')
        group['stat'] = stats
    return reply


def get(op, ifname, attrs=None, *, flags=(), phy_index=None, timeout=_TIMEOUT):
    """Run a <op>-get request and return the decoded reply."""
    name = _opname(op, 'get')
    fam, ops = _open(timeout)
    try:
        reply = _do(fam, ops, name, ifname, attrs, flags, phy_index)
        if name == 'stats-get' and reply:
            reply = _stats(fam, ops, ifname, reply)
        return reply
    finally:
        fam.sock.close()


def set(op, ifname, attrs, *, timeout=_TIMEOUT):
    """Run a <op>-set request; return the kernel's reply dict, or None."""
    name = _opname(op, 'set')
    fam, ops = _open(timeout)
    try:
        return _do(fam, ops, name, ifname, attrs, (), None)
    finally:
        fam.sock.close()


def strset(ifname, set_id, *, timeout=_TIMEOUT):
    """Names of string set `set_id` (an ETH_SS_* value), indexed by position."""
    fam, ops = _open(timeout)
    try:
        return _strset(fam, ops, ifname, set_id)
    finally:
        fam.sock.close()


def bitset(on=(), off=(), nomask=False):
    """Build a request bitset. With nomask the bitset is replaced by `on`."""
    if nomask and off:
        raise ValueError('a nomask bitset has no cleared bits')
    bits = []
    for items, value in ((on, True), (off, False)):
        for item in items:
            bit = {'index': item} if isinstance(item, int) else {'name': item}
            if value:
                bit['value'] = True
            bits.append(bit)
    result = {'bits': {'bit': bits}}
    if nomask:
        result['nomask'] = True
    return result


def _fcntl_ioctl(fd, request, arg):
    import fcntl
    return fcntl.ioctl(fd, request, arg)


def _ethtool_ioctl(ifname, payload):
    """Run one SIOCETHTOOL command on `payload`; return the buffer afterwards."""
    from array import array
    if isinstance(ifname, int) and not isinstance(ifname, bool):
        try:
            ifname = socket.if_indextoname(ifname)
        except OSError as exc:
            raise _from_errno(exc.errno or errno.ENODEV)
    name = _header(ifname, (), None)['dev-name'].encode('ascii')
    buf = array('B', payload)
    ifreq = struct.pack('16sP', name, buf.buffer_info()[0]).ljust(40, b'\x00')
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        _fcntl_ioctl(sock.fileno(), SIOCETHTOOL, ifreq)
    except OSError as exc:
        raise _from_errno(exc.errno or 0)
    finally:
        sock.close()
    return buf.tobytes()


def _cstr(raw):
    return raw.split(b'\x00', 1)[0].decode('utf-8', 'replace')


def drvinfo(ifname):
    """ETHTOOL_GDRVINFO as a dict (driver, version, fw-version, bus-info, ...)."""
    raw = _ethtool_ioctl(ifname, _DRVINFO.pack(_ETHTOOL_GDRVINFO, b'', b'', b'', b'', b'', b'', 0, 0, 0, 0, 0))
    fields = _DRVINFO.unpack(raw)
    return {
        'driver': _cstr(fields[1]), 'version': _cstr(fields[2]), 'fw-version': _cstr(fields[3]),
        'bus-info': _cstr(fields[4]), 'erom-version': _cstr(fields[5]),
        'n-priv-flags': fields[7], 'n-stats': fields[8], 'testinfo-len': fields[9],
        'eedump-len': fields[10], 'regdump-len': fields[11],
    }


def _stat_count(ifname):
    try:
        raw = _ethtool_ioctl(ifname, struct.pack('=IIQI', _ETHTOOL_GSSET_INFO, 0, 1 << ETH_SS_STATS, 0))
        _, _, mask, count = struct.unpack('=IIQI', raw)
        if mask & (1 << ETH_SS_STATS):
            return count
    except Unsupported:
        pass
    return drvinfo(ifname)['n-stats']


def driver_stats(ifname):
    """Driver statistics ({name: value}) from ETHTOOL_GSTRINGS and GSTATS."""
    count = _stat_count(ifname)
    if count == 0:
        return {}
    if count > _MAX_STATS:
        raise EthtoolError('too many driver statistics')
    raw = _ethtool_ioctl(ifname, struct.pack('=III', _ETHTOOL_GSTRINGS, ETH_SS_STATS, count)
                         + bytes(count * _GSTRING_LEN))
    count = min(count, struct.unpack_from('=I', raw, 8)[0])
    names = [_cstr(raw[12 + i * _GSTRING_LEN:12 + (i + 1) * _GSTRING_LEN]) for i in range(count)]
    raw = _ethtool_ioctl(ifname, struct.pack('=II', _ETHTOOL_GSTATS, count) + bytes(count * 8))
    count = min(count, struct.unpack_from('=I', raw, 4)[0])
    values = struct.unpack_from('=%dQ' % count, raw, 8)
    stats = {}
    for index in range(count):
        name = names[index]
        stats[name if name not in stats else '%s#%d' % (name, index)] = values[index]
    return stats


def rxfh_get(ifname):
    """RSS table and key through ETHTOOL_GRSSH: {'indir': [u32], 'hkey': bytes, 'hfunc': int}.

    `hfunc` is the kernel's hash function bitmask (bit N names string N of
    ETH_SS_RSS_HASH_FUNCS). Drivers without RSS raise Unsupported.
    """
    raw = _ethtool_ioctl(ifname, _RXFH.pack(_ETHTOOL_GRSSH, 0, 0, 0, 0, 0, 0))
    _, _, indir_size, key_size, hfunc, _, _ = _RXFH.unpack(raw)
    if indir_size > _MAX_INDIR or key_size > _MAX_HKEY:
        raise EthtoolError('RSS table or key too large')
    indir, hkey = [], b''
    if indir_size or key_size:
        raw = _ethtool_ioctl(
            ifname, _RXFH.pack(_ETHTOOL_GRSSH, 0, indir_size, key_size, 0, 0, 0)
            + bytes(indir_size * 4 + key_size))
        hfunc = _RXFH.unpack_from(raw)[4]
        indir = list(struct.unpack_from('=%dI' % indir_size, raw, _RXFH.size))
        start = _RXFH.size + indir_size * 4
        hkey = raw[start:start + key_size]
    return {'indir': indir, 'hkey': hkey, 'hfunc': hfunc}


def rxfh_set(ifname, *, hkey=None, indir=None):
    """Change the RSS hash key and/or indirection table through ETHTOOL_SRSSH.

    None leaves that part unchanged; the hash function is never changed. The
    kernel requires `hkey` and `indir` to have the device's exact sizes.
    """
    if hkey is None and indir is None:
        raise ValueError('nothing to change')
    body = b''
    indir_size = ETH_RXFH_INDIR_NO_CHANGE
    if indir is not None:
        if (not isinstance(indir, (list, tuple)) or not 0 < len(indir) <= _MAX_INDIR
                or any(type(q) is not int or not 0 <= q < 1 << 32 for q in indir)):
            raise ValueError('invalid RSS indirection table')
        indir_size = len(indir)
        body += struct.pack('=%dI' % indir_size, *indir)
    key_size = 0
    if hkey is not None:
        if not isinstance(hkey, (bytes, bytearray)) or not 0 < len(hkey) <= _MAX_HKEY:
            raise ValueError('invalid RSS hash key')
        key_size = len(hkey)
        body += bytes(hkey)
    _ethtool_ioctl(ifname, _RXFH.pack(_ETHTOOL_SRSSH, 0, indir_size, key_size, 0, 0, 0) + body)


def raw_text(args, *, timeout=6, max_bytes=65536):
    """stdout of `ethtool ARGS` (the executable the manifest selected), unparsed."""
    exe = os.environ.get('ESTUS_EXEC_ETHTOOL')
    if not exe:
        raise Unavailable('no ethtool executable was selected')
    import estus_runtime
    result = estus_runtime.run_bounded(
        [exe] + list(args), timeout=timeout, max_bytes=max_bytes, accepted=None)
    if result['timed_out']:
        raise EthtoolError('ethtool timed out', errno.ETIMEDOUT)
    if result['returncode'] != 0:
        message = result['stderr'].strip()[:256] or 'ethtool failed'
        if 'not supported' in (message + result['stdout']).lower():
            raise Unsupported(message, errno.EOPNOTSUPP)
        raise EthtoolError(message)
    return result['stdout']
