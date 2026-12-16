import errno
import hashlib
import json
import os
import re
import sys

import estus_runtime

SYSFS = '/sys/class/net/'
KEY_BYTES = 40
STANDARD = bytes.fromhex('6d5a56da255b0ec24167253d43a38fb0d0ca2bcbae7b30b477cb2da38030f20c6a42b73bbeac01fa')
PRESETS = {'standard': STANDARD, 'rotated': STANDARD[1:] + STANDARD[:1]}


def error_code(error):
    # The estus_ethtool errors by class name: the library is imported inside main() only.
    names = [cls.__name__ for cls in type(error).__mro__]
    if 'Unavailable' in names or 'Unsupported' in names:
        return 'unsupported_platform'
    if 'PermissionDenied' in names:
        return 'permission_denied'
    if 'NotFound' in names:
        return 'target_not_found'
    if getattr(error, 'errno', None) == errno.ETIMEDOUT:
        return 'timeout'
    return 'dependency_unavailable'


def refuse(code):
    print(json.dumps({'estus_error': {'code': code}}, separators=(',', ':')))
    sys.exit(1)


def rss_key(reply):
    # The kernel omits hkey when the driver has no RSS hash key; returns None then.
    if not isinstance(reply, dict):
        raise ValueError('RSS reply malformed')
    key = reply.get('hkey')
    if key is None:
        return None
    if type(key) is not bytes or len(key) != KEY_BYTES:
        raise ValueError('reviewed RSS operation requires a 40-byte key')
    return key


def plan_key(preset):
    # Returns the reviewed key bytes for a key preset.
    if preset not in PRESETS:
        raise ValueError('RSS key preset outside reviewed policy')
    return PRESETS[preset]


def summary(key):
    return {'key_bytes': len(key), 'key_sha256': hashlib.sha256(key).hexdigest()}


def read_key(eth, dev):
    # Netlink rss-get when the kernel has it, else the legacy ETHTOOL_GRSSH ioctl (RHEL 9's
    # 5.14 has no rss-get). Returns None when the driver has no RSS hash key.
    if eth.supports('rss-get'):
        return rss_key(eth.get('rss', dev))
    reply = eth.rxfh_get(dev)
    return rss_key(reply if reply['hkey'] else {})


def write_key(eth, dev, key):
    # Netlink rss-set where the kernel has it, else ETHTOOL_SRSSH with table and hash function unchanged.
    if eth.supports('rss-set'):
        eth.set('rss', dev, {'hkey': key})
    else:
        eth.rxfh_set(dev, hkey=key)


def change(eth):
    p = estus_runtime.request()[0]
    policy = estus_runtime.request()[1]
    dev = p['interface']
    if (policy['interface'] != '*' and dev != policy['interface']) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}', dev):
        raise ValueError('interface outside operator policy')
    with open(SYSFS + dev + '/address') as f:
        mac = f.read(64).strip()
    if policy['mac'] != '*' and mac != policy['mac']:
        raise ValueError('interface identity mismatch')
    if policy['driver'] != '*' and eth.drvinfo(dev)['driver'] != policy['driver']:
        raise ValueError('driver outside reviewed policy')
    if os.geteuid() != 0 or policy.get('allow_runtime_tuning') is not True:
        raise ValueError('privileged operator runtime tuning policy required')
    expected = plan_key(p['preset'])

    def observe():
        key = read_key(eth, dev)
        if key is None:
            refuse('unsupported_platform')
        return key

    before = observe()
    estus_runtime.mutation_started()
    write_key(eth, dev, expected)
    after = observe()
    if after != expected:
        raise ValueError('RSS key readback mismatch; partial effects possible, no automatic recovery')
    estus_runtime.receipt({'interface': dev, 'before': summary(before), 'after': summary(after), 'changed': before != after, 'verified': True, 'structured': True, 'persistence': 'runtime_only'})


def main():
    import estus_ethtool as eth
    try:
        change(eth)
    except eth.EthtoolError as error:
        refuse(error_code(error))


if __name__ == "__main__":
    main()
