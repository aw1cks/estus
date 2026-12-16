import errno
import json
import os
import re
import sys

import estus_runtime

SYSFS = '/sys/class/net/'
RX_SIZES = (64, 128, 256, 512, 1024)
MAX_RING = 1048576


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


def ring_rx(reply):
    # The kernel emits the RX ring only when the driver has one (maximum above 0).
    # Returns {'rx': current, 'maximum': maximum}, or None when the driver reports no RX ring.
    if not isinstance(reply, dict):
        raise ValueError('ring reply malformed')
    maximum = reply.get('rx-max')
    if maximum is None or (type(maximum) is int and maximum == 0):
        return None
    current = reply.get('rx')
    for value in (maximum, current):
        if type(value) is not int or not 0 <= value <= MAX_RING:
            raise ValueError('invalid numeric driver field')
    return {'rx': current, 'maximum': maximum}


def plan_rx(state, rx):
    # Returns the ethtool netlink rings-set attributes.
    if type(rx) is not int or rx not in RX_SIZES:
        raise ValueError('RX outside reviewed powers-of-two range')
    if rx > state['maximum']:
        raise ValueError('RX ring exceeds driver maximum')
    return {'rx': rx}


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

    def observe():
        state = ring_rx(eth.get('rings', dev))
        if state is None:
            refuse('unsupported_platform')
        return state

    before = observe()
    attrs = plan_rx(before, p['rx'])
    if not eth.supports('rings-set'):
        refuse('unsupported_platform')
    estus_runtime.mutation_started()
    eth.set('rings', dev, attrs)
    after = observe()
    if after['rx'] != p['rx']:
        raise ValueError('NIC mutation readback mismatch; partial effects possible, no automatic recovery')
    estus_runtime.receipt({'interface': dev, 'before': {'rx': before['rx']}, 'after': {'rx': after['rx']}, 'changed': before['rx'] != after['rx'], 'verified': True, 'structured': True, 'persistence': 'runtime_only'})


def main():
    import estus_ethtool as eth
    try:
        change(eth)
    except eth.EthtoolError as error:
        refuse(error_code(error))


if __name__ == "__main__":
    main()
