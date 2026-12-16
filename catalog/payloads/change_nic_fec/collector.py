import estus_runtime


class Unsupported(Exception):
    """The driver or device answered that it has no FEC capability."""


def fec_output(result):
    # ethtool exits 1 with `netlink error: Operation not supported` for tg3, igb, in-tree sfc
    # and USB gadgets: a capability answer, not a failure.
    if result['timed_out']:
        raise TimeoutError('subprocess deadline exceeded')
    if result['returncode'] != 0:
        if 'not supported' in result['stderr'].lower():
            raise Unsupported('FEC not supported by driver')
        raise estus_runtime.CommandFailed(
            'subprocess failed with exit ' + str(result['returncode']) + ': ' + result['stderr'].strip()[:1024])
    return result['stdout']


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


def parse_fec(text):
    if not isinstance(text, str) or len(text) > 65536 or len(text.encode('utf8')) > 65536:
        raise ValueError('FEC output exceeds bound')
    labels = {
        'Supported/Configured FEC encodings': 'configured',
        'Active FEC encoding': 'active',
    }
    # Reported tokens are mixed case (BaseR); `--set-fec` takes lowercase.
    modes = {'None': 'none', 'Off': 'off', 'Auto': 'auto', 'RS': 'rs', 'BaseR': 'baser', 'LLRS': 'llrs'}
    fields = {}
    for line in text.splitlines():
        label, sep, value = line.strip().partition(':')
        if not sep or label not in labels:
            continue
        field = labels[label]
        if field in fields:
            raise ValueError('duplicate FEC field')
        tokens = value.split()
        if not tokens or any(token not in modes for token in tokens):
            raise ValueError('unknown or missing FEC encoding')
        parsed = [modes[token] for token in tokens]
        if len(set(parsed)) != len(parsed):
            raise ValueError('duplicate FEC encoding')
        if field == 'active':
            if len(parsed) != 1:
                raise ValueError('ambiguous active FEC encoding')
            fields[field] = parsed[0]
        else:
            fields[field] = parsed
    if set(fields) != {'configured', 'active'}:
        raise ValueError('FEC capability unavailable')
    return fields


def main():
    import json
    import os
    import re
    import sys

    p = estus_runtime.request()[0]
    policy = estus_runtime.request()[1]
    if policy.get('allow_runtime_tuning') is not True or os.geteuid() != 0:
        raise ValueError('fixed privileged operator runtime tuning policy required')
    if not isinstance(p, dict) or set(p) != {'interface', 'mode'}:
        raise ValueError('closed FEC input required')
    dev = p['interface']
    mode = p['mode']
    if not isinstance(dev, str) or dev != policy['interface'] or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}', dev) or mode not in ('off', 'rs') or mode not in policy['modes']:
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

    def run(args):
        return fec_output(estus_runtime.run_bounded(
            [os.environ['ESTUS_EXEC_ETHTOOL']] + args, timeout=6, max_bytes=65536, accepted=None))

    def observe():
        return parse_fec(run(['--show-fec', dev]))

    def carrier():
        value = text(base + '/carrier', 8).strip()
        return int(value) if value in ('0', '1') else None

    try:
        before = observe()
    except Unsupported:
        print(json.dumps({'estus_error': {'code': 'unsupported_platform'}}))
        sys.exit(1)
    changed = before['configured'] != [mode]
    if changed:
        estus_runtime.mutation_started()
        run(['--set-fec', dev, 'encoding', mode])
        after = observe()
        # Only the configured encoding is verified: `--set-fec` returns in milliseconds while
        # 100G retraining takes seconds, during which active reads None and carrier 0.
        if after['configured'] != [mode]:
            raise ValueError('FEC mutation readback mismatch; partial effects possible, no automatic recovery')
    else:
        after = before
    link = carrier()
    settling = changed and (after['active'] == 'none' or link == 0)
    if not changed:
        note = 'configured encoding already matched; nothing was changed'
    elif settling:
        note = 'link_settling: the FEC change dropped the link and it is retraining; active encoding and carrier are as observed immediately after the change and were not waited for'
    else:
        note = 'the FEC change drops the link; carrier and active encoding were observed already restored'
    result = {
        'interface': dev,
        'driver': driver,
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
