import errno
import json
import os
import re
import sys
import estus_runtime

SOURCE = 'ethtool netlink pause-get; driver-reported flow control, not wire-level proof'
SOURCE_TEXT = 'ethtool -a raw output, not parsed; the kernel lacks ethtool netlink pause'
TEXT_BOUND = 2048


def pause_state(reply):
    # `reply` is a decoded pause-get reply; the three flags are 0 or 1.
    if not isinstance(reply, dict):
        raise ValueError('pause reply invalid')
    state = {}
    for name in ('autoneg', 'rx', 'tx'):
        value = reply.get(name)
        if isinstance(value, bool) or value not in (0, 1):
            raise ValueError('invalid boolean driver field')
        state[name] = value == 1
    return state


def read_pause(eth, dev):
    # Netlink first. Unavailable (no ethtool family or no pause command in this kernel) falls
    # back to the raw `ethtool -a` output: nothing is parsed from it.
    try:
        return {'structured': True, **pause_state(eth.get('pause', dev)), 'source': SOURCE}
    except eth.Unavailable:
        text = eth.raw_text(['-a', dev])
        if len(text) > TEXT_BOUND:
            raise estus_runtime.BoundExceeded('pause output exceeded bound')
        return {'structured': False, 'text': text, 'source': SOURCE_TEXT}


def failure_code(error):
    names = [cls.__name__ for cls in type(error).__mro__]
    if 'Unsupported' in names:
        return 'unsupported_platform'
    if 'PermissionDenied' in names:
        return 'permission_denied'
    if 'NotFound' in names:
        return 'target_not_found'
    if getattr(error, 'errno', None) == errno.ETIMEDOUT:
        return 'timeout'
    return 'dependency_unavailable'


def main():
    import estus_ethtool as eth
    p = estus_runtime.request()[0]
    policy = estus_runtime.request()[1]
    dev = p['interface']
    if dev != policy['interface'] or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}', dev):
        raise ValueError('interface outside operator policy')
    with open('/sys/class/net/' + dev + '/address') as f:
        mac = f.read(64).strip()
    if mac != policy['mac']:
        raise ValueError('interface identity mismatch')
    try:
        # The driver name comes from the legacy ioctl: netlink has no equivalent.
        if eth.drvinfo(dev)['driver'] != policy['driver']:
            raise ValueError('driver outside reviewed policy')
        state = read_pause(eth, dev)
    except eth.EthtoolError as error:
        print(json.dumps({'estus_error': {'code': failure_code(error)}}))
        sys.exit(1)
    estus_runtime.emit({'interface': dev, **state})


if __name__ == '__main__':
    main()
