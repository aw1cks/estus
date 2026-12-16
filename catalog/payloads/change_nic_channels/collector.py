import errno
import json
import os
import re
import sys

import estus_runtime

AXES = ('rx', 'tx', 'other', 'combined')
SYSFS = '/sys/class/net/'
MAX_COUNT = 1048576


def usb_bus(bus):
    # BMC gadgets (cdc_ether, rndis_host) expose /sys/class/net/<if>/device on subsystem usb.
    return bus == 'usb'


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


def channel_state(reply):
    # The kernel emits an axis only when the driver has it (maximum above 0), so an absent
    # axis is one the driver lacks. Five real geometries: Combined only (mlx5), Combined+Other
    # (igb, i40e, sfc), all four (ice), RX/TX/Combined (bnxt_en) and RX/TX only (tg3).
    if not isinstance(reply, dict):
        raise ValueError('channel reply malformed')
    state = {'maximum': {}, 'current': {}}
    for axis in AXES:
        maximum = reply.get(axis + '-max')
        count = reply.get(axis + '-count')
        if maximum is None or (type(maximum) is int and maximum == 0):
            state['maximum'][axis] = None
            state['current'][axis] = None
            continue
        for value in (maximum, count):
            if type(value) is not int or not 0 <= value <= MAX_COUNT:
                raise ValueError('invalid numeric driver field')
        state['maximum'][axis] = maximum
        state['current'][axis] = count
    return state


def plan_channels(state, requested):
    # Only axes the driver reports may be set, and never above its maximum. Returns the
    # ethtool netlink channels-set attributes.
    if not requested:
        raise ValueError('at least one channel axis required')
    for axis, value in requested.items():
        if axis not in AXES or type(value) is not int or not 0 <= value <= MAX_COUNT:
            raise ValueError('channel count outside reviewed range')
        if state['current'][axis] is None:
            raise ValueError('channel axis not supported by driver')
        if value > state['maximum'][axis]:
            raise ValueError('channel count exceeds driver maximum')
    return {axis + '-count': requested[axis] for axis in AXES if axis in requested}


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
    if usb_bus(os.path.basename(os.path.realpath(SYSFS + dev + '/device/subsystem'))):
        raise ValueError('USB gadget interface is not a physical NIC')
    if policy['driver'] != '*' and eth.drvinfo(dev)['driver'] != policy['driver']:
        raise ValueError('driver outside reviewed policy')
    if os.geteuid() != 0 or policy.get('allow_runtime_tuning') is not True:
        raise ValueError('privileged operator runtime tuning policy required')
    if not isinstance(p, dict) or not set(p) <= {'interface', 'rx', 'tx', 'other', 'combined'}:
        raise ValueError('closed channel input required')
    requested = {axis: p[axis] for axis in AXES if p.get(axis) is not None}

    def observe():
        return channel_state(eth.get('channels', dev))

    before = observe()
    if all(value is None for value in before['current'].values()):
        refuse('unsupported_platform')
    attrs = plan_channels(before, requested)
    if not eth.supports('channels-set'):
        refuse('unsupported_platform')
    expected = dict(before['current'])
    expected.update(requested)

    def report(state):
        return {axis: value for axis, value in state.items() if value is not None}

    estus_runtime.mutation_started()
    eth.set('channels', dev, attrs)
    after = observe()
    if after['current'] != expected:
        raise ValueError('NIC mutation readback mismatch; partial effects possible, no automatic recovery')
    estus_runtime.receipt({'interface': dev, 'before': report(before['current']), 'after': report(after['current']), 'changed': before['current'] != after['current'], 'verified': True, 'structured': True, 'persistence': 'runtime_only'})


def main():
    import estus_ethtool as eth
    try:
        change(eth)
    except eth.EthtoolError as error:
        refuse(error_code(error))


if __name__ == "__main__":
    main()
