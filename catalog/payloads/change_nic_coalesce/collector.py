import errno
import json
import os
import re
import sys

import estus_runtime

SYSFS = '/sys/class/net/'
MAX_FRAMES = 1048576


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


def tx_frames(reply):
    # `ethtool -c` calls the kernel's tx-max-frames attribute tx-frames. The kernel omits it
    # when the driver does not support it; returns None then.
    if not isinstance(reply, dict):
        raise ValueError('coalesce reply malformed')
    value = reply.get('tx-max-frames')
    if value is None:
        return None
    if type(value) is not int or not 0 <= value <= MAX_FRAMES:
        raise ValueError('invalid numeric driver field')
    return value


def require_static_tx(reply):
    # With adaptive TX coalescing (DIM) on, mlx5_core accepts tx-max-frames with success
    # yet keeps the DIM-chosen value. The mode is never toggled implicitly: refuse
    # until the operator has turned it off.
    if not isinstance(reply, dict):
        raise ValueError('coalesce reply malformed')
    adaptive = reply.get('use-adaptive-tx')
    if adaptive is None:
        return
    if type(adaptive) is not int or adaptive not in (0, 1):
        raise ValueError('invalid adaptive TX coalescing flag')
    if adaptive:
        raise ValueError('adaptive TX coalescing (use-adaptive-tx) is on and would override tx-frames; turn it off before setting a static value')


def plan_tx_frames(value):
    # Returns the ethtool netlink coalesce-set attributes.
    if type(value) is not int or value not in (0, 1):
        raise ValueError('value outside reviewed range')
    return {'tx-max-frames': value}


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
    attrs = plan_tx_frames(p['tx_frames'])

    def observe(reply):
        value = tx_frames(reply)
        if value is None:
            refuse('unsupported_platform')
        return {'tx_frames': value}

    with open(SYSFS + dev + '/flags') as f:
        flags = int(f.read(32).strip(), 16)
    if flags & 1:
        raise ValueError('reviewed Virtio TX NAPI coalescing requires interface down')
    reply = eth.get('coalesce', dev)
    before = observe(reply)
    require_static_tx(reply)
    if not eth.supports('coalesce-set'):
        refuse('unsupported_platform')
    estus_runtime.mutation_started()
    eth.set('coalesce', dev, attrs)
    after = observe(eth.get('coalesce', dev))
    if after != {'tx_frames': p['tx_frames']}:
        raise ValueError('NIC mutation readback mismatch; partial effects possible, no automatic recovery')
    estus_runtime.receipt({'interface': dev, 'before': before, 'after': after, 'changed': before != after, 'verified': True, 'structured': True, 'persistence': 'runtime_only'})


def main():
    import estus_ethtool as eth
    try:
        change(eth)
    except eth.EthtoolError as error:
        refuse(error_code(error))


if __name__ == "__main__":
    main()
