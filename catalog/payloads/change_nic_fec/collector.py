import estus_runtime

# The kernel's ethtool netlink `fec` request speaks ETHTOOL_LINK_MODE_*_BIT: the
# four encodings below are link-mode bits 49, 50, 51 and 74 (stable uapi). `off`
# is the bit the kernel calls FEC_NONE. The reply names a configured bit by its
# link-mode string; `active` is a bit index (any other value means no encoding
# is active, which is what ethtool prints as `None`).
FEC_BITS = {'off': 49, 'rs': 50, 'baser': 51, 'llrs': 74}
FEC_ACTIVE = {49: 'off', 50: 'rs', 51: 'baser', 74: 'llrs'}
FEC_NAMES = {
    'none': 'off', 'off': 'off', 'rs': 'rs', 'baser': 'baser', 'llrs': 'llrs',
    'bit49': 'off', 'bit50': 'rs', 'bit51': 'baser', 'bit74': 'llrs',
}
FEC_ORDER = ('auto', 'off', 'rs', 'baser', 'llrs')


def usb_bus(bus):
    # BMC gadgets (cdc_ether, rndis_host) expose /sys/class/net/<if>/device on subsystem usb.
    return bus == 'usb'


def default_route_devices(ipv4, ipv6):
    # Interfaces carrying a default route: /proc/net/route (dest and mask 0) and
    # /proc/net/ipv6_route (::/0). Parsing is bounded and tolerant of other rows.
    devices = set()
    for line in ipv4.splitlines()[1:513]:
        fields = line.split()
        if len(fields) >= 8 and fields[1] == '00000000' and fields[7] == '00000000':
            devices.add(fields[0])
    for line in ipv6.splitlines()[:513]:
        fields = line.split()
        if len(fields) >= 10 and fields[0] == '0' * 32 and fields[1] == '00':
            devices.add(fields[-1])
    return sorted(devices)


def fec_state(reply):
    # A decoded `fec-get` reply as {'configured': [token], 'active': token}, tokens
    # lowercase and ordered auto, off, rs, baser, llrs. A driver that configures no
    # encoding at all reports `none`, as `ethtool --show-fec` does.
    if not isinstance(reply, dict) or 'modes' not in reply or not isinstance(reply['modes'], list):
        raise ValueError('FEC capability unavailable')
    if len(reply['modes']) > 8:
        raise ValueError('FEC encoding list exceeds bound')
    tokens = []
    for name in reply['modes']:
        token = FEC_NAMES.get(name.lower()) if isinstance(name, str) else None
        if token is None:
            raise ValueError('unknown FEC encoding')
        tokens.append(token)
    if len(set(tokens)) != len(tokens):
        raise ValueError('duplicate FEC encoding')
    auto = reply.get('auto', 0)
    if type(auto) is not int or auto not in (0, 1):
        raise ValueError('invalid FEC auto flag')
    if auto:
        tokens.append('auto')
    configured = [token for token in FEC_ORDER if token in tokens] or ['none']
    active = reply.get('active')
    return {'configured': configured, 'active': FEC_ACTIVE.get(active, 'none') if type(active) is int else 'none'}


def fec_request(eth, mode):
    # `auto` hands selection back to the driver: every encoding bit off, auto on (the
    # inverse of any explicit mode). Otherwise select exactly `mode`: clear the other
    # encodings and automatic selection.
    if mode == 'auto':
        return {'modes': eth.bitset(off=sorted(FEC_BITS.values())), 'auto': 1}
    others = [bit for token, bit in sorted(FEC_BITS.items(), key=lambda item: item[1]) if token != mode]
    return {'modes': eth.bitset(on=[FEC_BITS[mode]], off=others), 'auto': 0}


def fec_matches(state, mode):
    # `auto` is verified by the automatic-selection flag alone (a driver may still
    # list the encodings it chooses among); an explicit mode must be the only one.
    if mode == 'auto':
        return 'auto' in state['configured']
    return state['configured'] == [mode]


def failure_code(error):
    # Closed estus_error code for a failed ethtool netlink request.
    import errno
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


def change(eth, dev, mode):
    # Netlink read, set, readback. Nothing is asked of the driver before the first
    # read succeeds, so an unavailable or unsupported family refuses unchanged.
    before = fec_state(eth.get('fec', dev))
    changed = not fec_matches(before, mode)
    if not changed:
        return before, before, False
    estus_runtime.mutation_started()
    eth.set('fec', dev, fec_request(eth, mode))
    after = fec_state(eth.get('fec', dev))
    # Only the configured encoding is verified: the set returns in milliseconds while
    # 100G retraining takes seconds (~9.5 s on mlx5), during which the link drops and
    # `active` is absent from the reply (reported as none), not a failure.
    if not fec_matches(after, mode):
        raise ValueError('FEC mutation readback mismatch; partial effects possible, no automatic recovery')
    return before, after, True


def settling_status(changed, link_before, link_after, active):
    # Only report link_settling when the port was not already link-down before the
    # change: an unplugged port (carrier 0 before and after) is not retraining.
    if not changed:
        return False, 'configured encoding already matched; nothing was changed'
    if link_before == 0 and link_after == 0:
        return False, 'interface had no carrier before or after the FEC change; configured encoding updated while link was down'
    if active == 'none' or link_after == 0:
        return True, 'link_settling: the FEC change dropped the link and it is retraining; active encoding and carrier are as observed immediately after the change and were not waited for'
    return False, 'the FEC change drops the link; carrier and active encoding were observed already restored'


def main():
    import json
    import os
    import re
    import sys

    import estus_ethtool as eth

    p = estus_runtime.request()[0]
    policy = estus_runtime.request()[1]
    if policy.get('allow_runtime_tuning') is not True or os.geteuid() != 0:
        raise ValueError('fixed privileged operator runtime tuning policy required')
    if not isinstance(p, dict) or set(p) != {'interface', 'mode'}:
        raise ValueError('closed FEC input required')
    dev = p['interface']
    mode = p['mode']
    if not isinstance(dev, str) or dev != policy['interface'] or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}', dev) or mode not in ('off', 'rs', 'auto') or mode not in policy['modes']:
        raise ValueError('FEC request outside operator policy')
    base = '/sys/class/net/' + dev
    with open(base + '/address') as source:
        mac = source.read(65)
    if len(mac) > 64 or mac.strip() != policy['mac']:
        raise ValueError('interface identity mismatch')
    if usb_bus(os.path.basename(os.path.realpath(base + '/device/subsystem'))):
        raise ValueError('USB gadget interface is not a physical NIC')
    driver_link = base + '/device/driver'
    if not os.path.islink(driver_link):
        raise ValueError('sysfs driver identity unavailable')
    driver = os.path.basename(os.path.realpath(driver_link))
    if driver != policy['driver']:
        raise ValueError('driver outside reviewed policy')

    def text(path, maximum):
        raw = estus_runtime.read_bytes(path, maximum, optional=True)
        return '' if raw is None else raw.decode('ascii', 'replace')

    # Every FEC change drops the link, even auto to rs: never retune the interface
    # (or a bond/bridge member) that carries the default route.
    routed = default_route_devices(text('/proc/net/route', 65536), text('/proc/net/ipv6_route', 65536))
    master = os.path.basename(os.path.realpath(base + '/master'))
    if dev in routed or (os.path.islink(base + '/master') and master in routed):
        raise ValueError('interface carries the default route; FEC change would drop management connectivity')

    def carrier():
        value = text(base + '/carrier', 8).strip()
        return int(value) if value in ('0', '1') else None

    link_before = carrier()
    try:
        before, after, changed = change(eth, dev, mode)
    except eth.EthtoolError as error:
        print(json.dumps({'estus_error': {'code': failure_code(error)}}))
        sys.exit(1)
    link = carrier()
    settling, note = settling_status(changed, link_before, link, after['active'])
    result = {
        'interface': dev,
        'driver': driver,
        'structured': True,
        'before': before,
        'after': after,
        'changed': changed,
        'verified': True,
        'verified_scope': 'configured_encoding',
        'link_settling': settling,
        'note': note,
        'persistence': 'runtime_only',
    }
    if link is not None:
        result['carrier'] = link
    estus_runtime.receipt(result)


if __name__ == '__main__':
    main()
